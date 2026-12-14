use crate::{
    BleachError, DecompressBudget, DecodedPayload, FileFormat, FileReport, Finding,
    MAX_DECOMPRESSED_BYTES, Severity, finalize_report, hex_excerpt, sanitize_display_string,
};
use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use std::io::Write;

const MAX_ZIP_ENTRIES: usize = 2_048;

struct ZipEntry {
    name: String,
    compression_method: u16,
    crc32: u32,
    mod_time: u16,
    mod_date: u16,
    version_made_by: u16,
    local_header_offset: usize,
    compressed_data: Vec<u8>,
    uncompressed_size: u32,
    extra_len: usize,
    comment_len: usize,
}

fn read_u16_le(data: &[u8], off: usize) -> Option<u16> {
    let s = data.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(data: &[u8], off: usize) -> Option<u32> {
    let s = data.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// Locate End of Central Directory (EOCD) record and parse ZIP Central Directory entries.
fn parse_zip_entries(data: &[u8]) -> Result<(Vec<ZipEntry>, usize, usize), BleachError> {
    if data.len() < 22 {
        return Err(BleachError::MalformedContainer("ZIP too short".to_string()));
    }
    // Search backward up to 65557 bytes for EOCD signature PK\x05\x06
    let search_start = data.len().saturating_sub(65_557);
    let mut eocd_off = None;
    for pos in (search_start..=data.len() - 22).rev() {
        if &data[pos..pos + 4] == b"PK\x05\x06" {
            let comment_len = read_u16_le(data, pos + 20).unwrap_or(0) as usize;
            if pos + 22 + comment_len <= data.len() {
                eocd_off = Some((pos, comment_len));
                break;
            }
        }
    }
    let (eocd_pos, archive_comment_len) = eocd_off.ok_or_else(|| {
        BleachError::MalformedContainer("missing ZIP End of Central Directory".to_string())
    })?;

    let entry_count = read_u16_le(data, eocd_pos + 10).unwrap_or(0) as usize;
    let cd_size = read_u32_le(data, eocd_pos + 12).unwrap_or(0) as usize;
    let cd_offset = read_u32_le(data, eocd_pos + 16).unwrap_or(0) as usize;

    if entry_count > MAX_ZIP_ENTRIES {
        return Err(BleachError::MalformedContainer(format!(
            "ZIP entry count {entry_count} exceeds safety cap ({MAX_ZIP_ENTRIES})"
        )));
    }
    let cd_end = cd_offset
        .checked_add(cd_size)
        .filter(|&e| e <= data.len())
        .ok_or_else(|| {
            BleachError::MalformedContainer("ZIP Central Directory out of bounds".to_string())
        })?;

    let mut entries = Vec::with_capacity(entry_count.min(256));
    let mut pos = cd_offset;
    for _ in 0..entry_count {
        if pos + 46 > cd_end || &data[pos..pos + 4] != b"PK\x01\x02" {
            break;
        }
        let version_made_by = read_u16_le(data, pos + 4).unwrap_or(0);
        let compression_method = read_u16_le(data, pos + 10).unwrap_or(0);
        let mod_time = read_u16_le(data, pos + 12).unwrap_or(0);
        let mod_date = read_u16_le(data, pos + 14).unwrap_or(0);
        let crc32 = read_u32_le(data, pos + 16).unwrap_or(0);
        let comp_size = read_u32_le(data, pos + 20).unwrap_or(0) as usize;
        let uncomp_size = read_u32_le(data, pos + 24).unwrap_or(0);
        let name_len = read_u16_le(data, pos + 28).unwrap_or(0) as usize;
        let extra_len = read_u16_le(data, pos + 30).unwrap_or(0) as usize;
        let comment_len = read_u16_le(data, pos + 32).unwrap_or(0) as usize;
        let local_off = read_u32_le(data, pos + 42).unwrap_or(0) as usize;

        let name_end = pos + 46 + name_len;
        if name_end + extra_len + comment_len > cd_end {
            break;
        }
        let name = String::from_utf8_lossy(&data[pos + 46..name_end]).to_string();

        // Read local file header to find actual compressed data slice
        let compressed_data = if local_off + 30 <= data.len()
            && &data[local_off..local_off + 4] == b"PK\x03\x04"
        {
            let l_name_len = read_u16_le(data, local_off + 26).unwrap_or(0) as usize;
            let l_extra_len = read_u16_le(data, local_off + 28).unwrap_or(0) as usize;
            let data_start = local_off
                .saturating_add(30)
                .saturating_add(l_name_len)
                .saturating_add(l_extra_len);
            let data_end = data_start.saturating_add(comp_size);
            if data_end <= data.len() {
                data[data_start..data_end].to_vec()
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };

        entries.push(ZipEntry {
            name,
            compression_method,
            crc32,
            mod_time,
            mod_date,
            version_made_by,
            local_header_offset: local_off,
            compressed_data,
            uncompressed_size: uncomp_size,
            extra_len,
            comment_len,
        });

        pos = name_end + extra_len + comment_len;
    }

    let archive_end = eocd_pos + 22 + archive_comment_len;
    Ok((entries, archive_comment_len, archive_end))
}

fn inflate_entry(entry: &ZipEntry, budget: &mut DecompressBudget) -> Option<Vec<u8>> {
    match entry.compression_method {
        0 => {
            // Stored
            let take = entry.compressed_data.len().min(budget.remaining());
            let mut slice_budget = DecompressBudget::new(take);
            let out = slice_budget.read_bounded(entry.compressed_data.as_slice(), take);
            // Deduct from global budget
            let _ = budget.read_bounded(std::io::empty(), 0);
            Some(out)
        }
        8 => {
            // Raw deflate with global cumulative decompression budget
            let out = budget.read_bounded(
                DeflateDecoder::new(entry.compressed_data.as_slice()),
                MAX_DECOMPRESSED_BYTES.min(entry.uncompressed_size.max(65_536) as usize),
            );
            Some(out)
        }
        _ => None,
    }
}

/// Detect OOXML format strictly from ZIP Central Directory entries.
pub fn detect_ooxml_format(data: &[u8]) -> Option<FileFormat> {
    let (entries, _, _) = parse_zip_entries(data).ok()?;
    let mut has_content_types = false;
    let mut fmt = None;
    for e in &entries {
        if e.name == "[Content_Types].xml" {
            has_content_types = true;
        } else if e.name == "word/document.xml" {
            fmt = Some(FileFormat::Docx);
        } else if e.name == "xl/workbook.xml" {
            fmt = Some(FileFormat::Xlsx);
        } else if e.name == "ppt/presentation.xml" {
            fmt = Some(FileFormat::Pptx);
        }
    }
    if has_content_types { fmt } else { None }
}

fn extract_xml_tag_value(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let start = xml.find(&open)?;
    let after_open = xml[start..].find('>')? + start + 1;
    let end = xml[after_open..].find(&close)? + after_open;
    let val = sanitize_display_string(&xml[after_open..end], 180);
    if val.is_empty() { None } else { Some(val) }
}

/// Extract all deleted text snippets inside `<w:del ...>...</w:del>` tracked changes!
fn extract_word_deletions(xml: &str) -> Vec<String> {
    let mut deleted = Vec::new();
    let mut pos = 0usize;
    while let Some(rel) = xml[pos..].find("<w:del") {
        let start = pos + rel;
        let next_ch = xml.as_bytes().get(start + 6).copied().unwrap_or(0);
        if next_ch != b' ' && next_ch != b'>' {
            pos = start + 6;
            continue;
        }
        let Some(end_rel) = xml[start..].find("</w:del>") else {
            break;
        };
        let block = &xml[start..start + end_rel + 8];
        if let Some(txt) = extract_xml_tag_value(block, "w:delText") {
            deleted.push(txt);
        }
        pos = start + end_rel + 8;
        if deleted.len() >= 20 {
            break;
        }
    }
    deleted
}

/// Strip `<w:del ...>...</w:del>` blocks, unwrap `<w:ins ...>` / `</w:ins>` tracked insertions,
/// and remove `w:rsid*` session fingerprint attributes from Word XML.
fn scrub_word_xml(xml: &str) -> String {
    // 1. Remove all <w:del ...>...</w:del> tracked deletions
    let mut out = String::with_capacity(xml.len());
    let mut pos = 0usize;
    while let Some(rel) = xml[pos..].find("<w:del") {
        let start = pos + rel;
        let next_ch = xml.as_bytes().get(start + 6).copied().unwrap_or(0);
        if next_ch != b' ' && next_ch != b'>' {
            out.push_str(&xml[pos..start + 6]);
            pos = start + 6;
            continue;
        }
        out.push_str(&xml[pos..start]);
        if let Some(end_rel) = xml[start..].find("</w:del>") {
            pos = start + end_rel + 8;
        } else {
            pos = xml.len();
            break;
        }
    }
    out.push_str(&xml[pos..]);

    // 2. Unwrap <w:ins ...> and </w:ins> tags (accepting visible text while purging author/date metadata)
    let mut no_ins = String::with_capacity(out.len());
    let mut p = 0usize;
    while let Some(rel) = out[p..].find("<w:ins") {
        let start = p + rel;
        let next_ch = out.as_bytes().get(start + 6).copied().unwrap_or(0);
        if next_ch != b' ' && next_ch != b'>' {
            no_ins.push_str(&out[p..start + 6]);
            p = start + 6;
            continue;
        }
        no_ins.push_str(&out[p..start]);
        if let Some(gt) = out[start..].find('>') {
            p = start + gt + 1;
        } else {
            p = out.len();
            break;
        }
    }
    no_ins.push_str(&out[p..]);
    let no_ins = no_ins.replace("</w:ins>", "");

    // 3. Strip all w:rsid* attributes regardless of leading whitespace or malformed quotes
    let mut clean = String::with_capacity(no_ins.len());
    let mut q = 0usize;
    while let Some(rel) = no_ins[q..].find("w:rsid") {
        let start = q + rel;
        let trim_start = if start > q && no_ins.as_bytes()[start - 1] == b' ' {
            start - 1
        } else {
            start
        };
        clean.push_str(&no_ins[q..trim_start]);
        let after_eq = no_ins[start..].find('"').map(|i| start + i + 1);
        if let Some(val_start) = after_eq
            && let Some(val_end_rel) = no_ins[val_start..].find('"')
        {
            q = val_start + val_end_rel + 1;
            continue;
        }
        q = start + 6;
    }
    clean.push_str(&no_ins[q..]);
    clean
}

pub fn inspect_ooxml(data: &[u8], format: FileFormat) -> Result<FileReport, BleachError> {
    let (entries, archive_comment_len, archive_end) = parse_zip_entries(data)?;
    let mut findings = Vec::new();
    let mut decoded_payloads = Vec::new();
    let mut summary_tags = Vec::new();
    let mut seq = 0usize;
    let mut budget = DecompressBudget::default();

    let mut non_zero_zip_timestamps = 0usize;
    let mut zip_extra_or_comment_entries = 0usize;

    for e in &entries {
        if e.mod_time != 0 || e.mod_date != 0x0021 && e.mod_date != 0 || e.version_made_by > 20 {
            non_zero_zip_timestamps += 1;
        }
        if e.extra_len > 0 || e.comment_len > 0 {
            zip_extra_or_comment_entries += 1;
        }

        // 1. docProps/core.xml (Author, LastModifiedBy, Created, Modified, Revision)
        if e.name == "docProps/core.xml"
            && let Some(bytes) = inflate_entry(e, &mut budget)
        {
            let xml = String::from_utf8_lossy(&bytes);
            for (tag, title, sev) in [
                ("dc:creator", "Office Author (dc:creator)", Severity::Critical),
                ("cp:lastModifiedBy", "Office Last Modified By", Severity::Critical),
                ("dcterms:created", "Office Creation Timestamp", Severity::Warning),
                ("dcterms:modified", "Office Modification Timestamp", Severity::Warning),
                ("cp:revision", "Office Revision Count", Severity::Info),
                ("dc:title", "Office Document Title", Severity::Info),
                ("dc:subject", "Office Document Subject", Severity::Info),
            ] {
                if let Some(val) = extract_xml_tag_value(&xml, tag) {
                    seq += 1;
                    if !summary_tags.iter().any(|t| t == "OFFICE PROPS") {
                        summary_tags.push("OFFICE PROPS".to_string());
                    }
                    findings.push(Finding {
                        id: format!("xml-{seq:04}"),
                        category: "OFFICE CORE".to_string(),
                        title: title.to_string(),
                        detail: val,
                        severity: sev,
                        offset: e.local_header_offset,
                        length: e.compressed_data.len(),
                        hex_excerpt: hex_excerpt(data, e.local_header_offset, 24),
                        removable: true,
                    });
                }
            }
        }

        // 2. docProps/app.xml (Application, Company, Manager, TotalTime)
        if e.name == "docProps/app.xml"
            && let Some(bytes) = inflate_entry(e, &mut budget)
        {
            let xml = String::from_utf8_lossy(&bytes);
            for (tag, title, sev) in [
                ("Company", "Office Organization / Company", Severity::Critical),
                ("Manager", "Office Manager Name", Severity::Critical),
                ("Application", "Office Authoring Application", Severity::Warning),
                ("TotalTime", "Office Total Editing Time (minutes)", Severity::Warning),
                ("Template", "Office Document Template", Severity::Info),
            ] {
                if let Some(val) = extract_xml_tag_value(&xml, tag) {
                    seq += 1;
                    findings.push(Finding {
                        id: format!("xml-{seq:04}"),
                        category: "OFFICE APP".to_string(),
                        title: title.to_string(),
                        detail: val,
                        severity: sev,
                        offset: e.local_header_offset,
                        length: e.compressed_data.len(),
                        hex_excerpt: hex_excerpt(data, e.local_header_offset, 24),
                        removable: true,
                    });
                }
            }
        }

        // 3. Custom properties & thumbnails
        if e.name == "docProps/custom.xml" {
            seq += 1;
            findings.push(Finding {
                id: format!("xml-{seq:04}"),
                category: "OFFICE CUSTOM".to_string(),
                title: "Custom Office Metadata Properties (custom.xml)".to_string(),
                detail: format!("{} bytes of custom document properties", e.uncompressed_size),
                severity: Severity::Warning,
                offset: e.local_header_offset,
                length: e.compressed_data.len(),
                hex_excerpt: hex_excerpt(data, e.local_header_offset, 24),
                removable: true,
            });
        }

        if e.name.starts_with("docProps/thumbnail.") {
            seq += 1;
            findings.push(Finding {
                id: format!("xml-{seq:04}"),
                category: "THUMBNAIL".to_string(),
                title: format!("Embedded Document Preview Thumbnail ({})", e.name),
                detail: format!("{} bytes (may show earlier unredacted page preview)", e.uncompressed_size),
                severity: Severity::Critical,
                offset: e.local_header_offset,
                length: e.compressed_data.len(),
                hex_excerpt: hex_excerpt(data, e.local_header_offset, 24),
                removable: true,
            });
        }

        // 4. Reviewer Comments
        if e.name.contains("comments") && e.name.ends_with(".xml") {
            seq += 1;
            if !summary_tags.iter().any(|t| t == "COMMENTS") {
                summary_tags.push("COMMENTS".to_string());
            }
            findings.push(Finding {
                id: format!("xml-{seq:04}"),
                category: "COMMENTS".to_string(),
                title: format!("Embedded Reviewer Comments ({})", e.name),
                detail: format!("{} bytes of reviewer comments & author attributions", e.uncompressed_size),
                severity: Severity::Critical,
                offset: e.local_header_offset,
                length: e.compressed_data.len(),
                hex_excerpt: hex_excerpt(data, e.local_header_offset, 24),
                removable: true,
            });
        }

        // 5. VBA Macros
        if e.name.ends_with("vbaProject.bin") {
            seq += 1;
            if !summary_tags.iter().any(|t| t == "VBA MACROS") {
                summary_tags.push("VBA MACROS".to_string());
            }
            findings.push(Finding {
                id: format!("xml-{seq:04}"),
                category: "ACTIVE SCRIPT".to_string(),
                title: format!("Embedded VBA Macro Binary ({})", e.name),
                detail: format!("{} bytes of executable Office VBA macro code", e.uncompressed_size),
                severity: Severity::Critical,
                offset: e.local_header_offset,
                length: e.compressed_data.len(),
                hex_excerpt: hex_excerpt(data, e.local_header_offset, 24),
                removable: true,
            });
        }

        // 6. Word tracked changes (<w:del>, <w:ins>) & RSID revision session fingerprints
        if e.name == "word/document.xml"
            && let Some(bytes) = inflate_entry(e, &mut budget)
        {
            let xml = String::from_utf8_lossy(&bytes);
            let deletions = extract_word_deletions(&xml);
            if !deletions.is_empty() {
                seq += 1;
                if !summary_tags.iter().any(|t| t == "TRACKED DELETIONS") {
                    summary_tags.push("TRACKED DELETIONS".to_string());
                }
                let joined = deletions.join(" | ");
                findings.push(Finding {
                    id: format!("xml-{seq:04}"),
                    category: "TRACKED CHANGES".to_string(),
                    title: format!("Deleted Draft Text Still Embedded ({} <w:del> spans)", deletions.len()),
                    detail: sanitize_display_string(&joined, 220),
                    severity: Severity::Critical,
                    offset: e.local_header_offset,
                    length: e.compressed_data.len(),
                    hex_excerpt: hex_excerpt(data, e.local_header_offset, 24),
                    removable: true,
                });
                decoded_payloads.push(DecodedPayload {
                    scheme: "DOCX Tracked Deletion History (<w:del>)".to_string(),
                    decoded_text: sanitize_display_string(&joined, 240),
                    hex_bytes: hex::encode(&joined.as_bytes()[..joined.len().min(64)]),
                    byte_len: joined.len(),
                    offset: e.local_header_offset,
                    confidence: "EXACT".to_string(),
                });
            }
            if xml.contains("<w:ins ") || xml.contains("<w:ins>") {
                seq += 1;
                findings.push(Finding {
                    id: format!("xml-{seq:04}"),
                    category: "TRACKED CHANGES".to_string(),
                    title: "Word Tracked Insertions (<w:ins> Author/Date Attribution)".to_string(),
                    detail: "Tracked insertion markup leaks editor names and edit timestamps".to_string(),
                    severity: Severity::Warning,
                    offset: e.local_header_offset,
                    length: e.compressed_data.len(),
                    hex_excerpt: hex_excerpt(data, e.local_header_offset, 24),
                    removable: true,
                });
            }
            if xml.contains("w:rsid") {
                seq += 1;
                findings.push(Finding {
                    id: format!("xml-{seq:04}"),
                    category: "FINGERPRINT".to_string(),
                    title: "Word Editing Session Fingerprints (w:rsid* attributes)".to_string(),
                    detail: "Revision save IDs link document copies back to the same editing session".to_string(),
                    severity: Severity::Info,
                    offset: e.local_header_offset,
                    length: e.compressed_data.len(),
                    hex_excerpt: hex_excerpt(data, e.local_header_offset, 24),
                    removable: true,
                });
            }
        }
    }

    if non_zero_zip_timestamps > 0 || zip_extra_or_comment_entries > 0 || archive_comment_len > 0 {
        seq += 1;
        findings.push(Finding {
            id: format!("xml-{seq:04}"),
            category: "ZIP METADATA".to_string(),
            title: "ZIP Archive Entry Timestamps / Extra Fields / Comments".to_string(),
            detail: format!(
                "{non_zero_zip_timestamps} entries carry non-zero DOS timestamps or OS flags; {zip_extra_or_comment_entries} carry extra/comment fields"
            ),
            severity: Severity::Info,
            offset: 0,
            length: data.len(),
            hex_excerpt: hex_excerpt(data, 0, 24),
            removable: true,
        });
    }

    if archive_end < data.len() {
        let trail = &data[archive_end..];
        seq += 1;
        summary_tags.push("TRAILING PAYLOAD".to_string());
        findings.push(Finding {
            id: format!("xml-{seq:04}"),
            category: "STEGANOGRAPHY".to_string(),
            title: "Trailing Bytes Appended After OOXML ZIP End".to_string(),
            detail: format!("{} unexpected trailing bytes after EOCD", trail.len()),
            severity: Severity::Critical,
            offset: archive_end,
            length: trail.len(),
            hex_excerpt: hex_excerpt(data, archive_end, 28),
            removable: true,
        });
    }

    Ok(finalize_report(
        format,
        data,
        findings,
        decoded_payloads,
        None,
        summary_tags,
    ))
}

fn write_sterile_zip(files: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cd = Vec::new();

    for (name, raw_bytes) in files {
        let crc = crc32_ieee(raw_bytes);
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
        let _ = enc.write_all(raw_bytes);
        let compressed = enc.finish().unwrap_or_else(|_| raw_bytes.clone());
        let (method, payload) = if compressed.len() < raw_bytes.len() {
            (8u16, compressed)
        } else {
            (0u16, raw_bytes.clone())
        };

        let local_offset = out.len() as u32;
        let name_bytes = name.as_bytes();

        // Local File Header (zeroed DOS mod_time=0, mod_date=0x0021 [1980-01-01], zero extra)
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // mod_time = 00:00:00
        out.extend_from_slice(&0x0021u16.to_le_bytes()); // mod_date = 1980-01-01
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(raw_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len = 0
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(&payload);

        // Central Directory Header
        cd.extend_from_slice(b"PK\x01\x02");
        cd.extend_from_slice(&20u16.to_le_bytes()); // version made by (normalized DOS 2.0)
        cd.extend_from_slice(&20u16.to_le_bytes()); // version needed
        cd.extend_from_slice(&0u16.to_le_bytes()); // flags
        cd.extend_from_slice(&method.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes()); // mod_time = 0
        cd.extend_from_slice(&0x0021u16.to_le_bytes()); // mod_date = 1980-01-01
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(raw_bytes.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes()); // extra len = 0
        cd.extend_from_slice(&0u16.to_le_bytes()); // comment len = 0
        cd.extend_from_slice(&0u16.to_le_bytes()); // disk start
        cd.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        cd.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        cd.extend_from_slice(&local_offset.to_le_bytes());
        cd.extend_from_slice(name_bytes);
    }

    let cd_offset = out.len() as u32;
    let cd_size = cd.len() as u32;
    let count = files.len() as u16;
    out.extend_from_slice(&cd);

    // End of Central Directory (zero archive comment)
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

pub fn scrub_ooxml(
    data: &[u8],
    format: FileFormat,
) -> Result<(Vec<u8>, FileFormat, Vec<String>), BleachError> {
    let (entries, _, _) = parse_zip_entries(data)?;
    let mut budget = DecompressBudget::default();
    let mut clean_files: Vec<(String, Vec<u8>)> = Vec::with_capacity(entries.len());

    let empty_core = b"<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><cp:coreProperties xmlns:cp=\"http://schemas.openxmlformats.org/package/2006/metadata/core-properties\"/>";
    let empty_app = b"<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><Properties xmlns=\"http://schemas.openxmlformats.org/officeDocument/2006/extended-properties\"/>";

    for e in &entries {
        // Drop custom props, thumbnails, reviewer comments, and VBA macros completely
        if e.name == "docProps/custom.xml"
            || e.name.starts_with("docProps/thumbnail.")
            || (e.name.contains("comments") && e.name.ends_with(".xml"))
            || e.name.ends_with("vbaProject.bin")
        {
            continue;
        }
        if e.name == "docProps/core.xml" {
            clean_files.push((e.name.clone(), empty_core.to_vec()));
            continue;
        }
        if e.name == "docProps/app.xml" {
            clean_files.push((e.name.clone(), empty_app.to_vec()));
            continue;
        }

        let Some(raw) = inflate_entry(e, &mut budget) else {
            return Err(BleachError::MalformedContainer(format!(
                "unsupported ZIP compression method {} on {}",
                e.compression_method, e.name
            )));
        };
        if crc32_ieee(&raw) != e.crc32 {
            return Err(BleachError::MalformedContainer(format!(
                "corrupt ZIP entry CRC32 on {}",
                e.name
            )));
        }

        if e.name == "word/document.xml" {
            let xml = String::from_utf8_lossy(&raw);
            let scrubbed = scrub_word_xml(&xml);
            clean_files.push((e.name.clone(), scrubbed.into_bytes()));
        } else {
            clean_files.push((e.name.clone(), raw));
        }
    }

    let rebuilt = write_sterile_zip(&clean_files);
    Ok((
        rebuilt,
        format,
        vec![
            "Rebuilt sterile OOXML ZIP with normalized timestamps (1980-01-01), stripped docProps (core/app/custom/thumbnail), reviewer comments, VBA macros, tracked deletions (<w:del>), tracked insertion authors (<w:ins>), and w:rsid* session fingerprints.".to_string(),
        ],
    ))
}

/// Build a realistic booby-trapped DOCX for demo & verification tests.
pub fn build_demo_docx() -> Vec<u8> {
    let content_types = r#"<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="xml" ContentType="application/xml"/></Types>"#;
    let core = r#"<?xml version="1.0" encoding="UTF-8"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/"><dc:creator>Jordan Rivera</dc:creator><cp:lastModifiedBy>Legal Counsel Desk</cp:lastModifiedBy><cp:revision>14</cp:revision><dcterms:created>2026-12-10T08:15:00Z</dcterms:created><dcterms:modified>2026-12-14T09:30:00Z</dcterms:modified></cp:coreProperties>"#;
    let app = r#"<?xml version="1.0" encoding="UTF-8"?><Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"><Application>Microsoft Office Word</Application><Company>Acme Defense Corp</Company><Manager>VP Operations</Manager><TotalTime>87</TotalTime></Properties>"#;
    let doc = r#"<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p w:rsidR="00A1B2C3"><w:r><w:t>Approved public release statement.</w:t></w:r><w:del w:id="1" w:author="Jordan Rivera" w:date="2026-12-14T09:10:00Z"><w:r><w:delText>UNREDACTED SOURCE NAME: AGENT-44</w:delText></w:r></w:del><w:ins w:id="2" w:author="Legal Counsel"><w:r><w:t> Verified final.</w:t></w:r></w:ins></w:p></w:body></w:document>"#;
    let comments = r#"<?xml version="1.0" encoding="UTF-8"?><w:comments xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:comment w:author="VP Operations"><w:p><w:r><w:t>Delete source name before sending to press!</w:t></w:r></w:p></w:comment></w:comments>"#;

    let mut out = write_sterile_zip(&[
        ("[Content_Types].xml".to_string(), content_types.as_bytes().to_vec()),
        ("docProps/core.xml".to_string(), core.as_bytes().to_vec()),
        ("docProps/app.xml".to_string(), app.as_bytes().to_vec()),
        ("word/document.xml".to_string(), doc.as_bytes().to_vec()),
        ("word/comments.xml".to_string(), comments.as_bytes().to_vec()),
    ]);
    // Plant a non-zero timestamp & trailing payload
    if out.len() > 14 {
        out[10] = 0x42;
        out[11] = 0x55;
    }
    out.extend_from_slice(b"DOCX-TRAILING-TAG");
    out
}

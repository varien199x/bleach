//! OOXML (`DOCX` / `XLSX` / `PPTX`) forensic X-ray parser and sterile ZIP rebuilder.
//!
//! # XML Handling Policy (Task 2)
//! General entity definitions are never expanded. External entities (DTD fetching) are impossible
//! by construction — zero network. Parameter-entity tricks therefore cannot cause expansion; worst
//! case is literal passthrough. All XML sweeps operate structurally over raw bytes in single-pass
//! linear time, with extracted string values capped at `MAX_XML_STRING_BYTES` (256 KiB).
//!
//! # VBA Macro Policy (Task 3)
//! `vbaProject.bin` (Compound File Binary) is NEVER deep-parsed (zero FAT/mini-FAT/directory
//! traversal). BLEACH reports presence, byte size, and at most a bounded raw printable-ASCII
//! heuristic harvest (first 32 runs >= 8 chars, <= 128 chars each, <= 4 KiB total) before
//! stripping the entry completely on scrub.
//!
//! # Inflate Site Inventory (Task 1 — 100% DecompressBudget-accounted)
//! 1. `inflate_entry()` — method 0 (Stored) -> `budget.consume_stored(..., MAX_OOXML_ENTRY_INFLATED_BYTES, ...)`
//! 2. `inflate_entry()` — method 8 (Deflate) -> `budget.read_strict(DeflateDecoder::new(...), MAX_OOXML_ENTRY_INFLATED_BYTES, ...)`
//!
//! No other `flate2` / `DeflateDecoder` / `ZlibDecoder` inflate call exists in this module.

use crate::{
    BleachError, DecompressBudget, DecodedPayload, FileFormat, FileReport, Finding,
    MAX_DECOMPRESSED_BYTES, MAX_OOXML_ENTRY_INFLATED_BYTES, Severity, finalize_report,
    hex_excerpt, sanitize_display_string,
};
use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use std::io::Write;

pub const MAX_ZIP_ENTRIES: usize = 4_096;
pub const MAX_XML_STRING_BYTES: usize = 256 * 1024; // 256 KiB defense-in-depth cap per extracted string
const VBA_HARVEST_MIN_RUN: usize = 8;
const VBA_HARVEST_MAX_RUNS: usize = 32;
const VBA_HARVEST_MAX_RUN_LEN: usize = 128;
const VBA_HARVEST_MAX_TOTAL_BYTES: usize = 4 * 1024; // 4 KiB total harvest cap

struct ZipEntry {
    name: String,
    compression_method: u16,
    flags: u16,
    crc32: u32,
    mod_time: u16,
    mod_date: u16,
    version_made_by: u16,
    local_header_offset: usize,
    compressed_data: Vec<u8>,
    uncompressed_size: u32,
    extra_len: usize,
    comment_len: usize,
    skipped_reason: Option<String>,
}

struct ParsedZip {
    entries: Vec<ZipEntry>,
    archive_comment_len: usize,
    archive_end: usize,
}

fn read_u16_le(data: &[u8], off: usize) -> Option<u16> {
    let s = data.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(data: &[u8], off: usize) -> Option<u32> {
    let s = data.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn u64_to_usize_checked(v: u64, limit: usize) -> Option<usize> {
    let u = usize::try_from(v).ok()?;
    if u <= limit { Some(u) } else { None }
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

fn is_primary_ooxml_part(name: &str) -> bool {
    matches!(
        name,
        "[Content_Types].xml" | "word/document.xml" | "xl/workbook.xml" | "ppt/presentation.xml"
    )
}

fn is_vba_or_bin_part(name: &str) -> bool {
    name.ends_with("vbaProject.bin")
        || ((name.starts_with("word/") || name.starts_with("xl/") || name.starts_with("ppt/"))
            && name.ends_with(".bin"))
}

fn locate_eocd(data: &[u8]) -> Option<(usize, usize)> {
    if data.len() < 22 {
        return None;
    }
    let search_start = data.len().saturating_sub(65_557);
    for pos in (search_start..=data.len() - 22).rev() {
        if &data[pos..pos + 4] == b"PK\x05\x06" {
            let comment_len = read_u16_le(data, pos + 20).unwrap_or(0) as usize;
            if pos.saturating_add(22).saturating_add(comment_len) <= data.len() {
                return Some((pos, comment_len));
            }
        }
    }
    None
}

/// Parse ZIP Central Directory with strict `u64 -> usize` saturating/checked bounds,
/// `MAX_ZIP_ENTRIES` enforcement, pre-allocation uncompressed-size budget check, and
/// soft per-entry handling for overlapping / data-descriptor edge cases.
fn parse_zip_entries(data: &[u8]) -> Result<ParsedZip, BleachError> {
    let (eocd_pos, archive_comment_len) = locate_eocd(data).ok_or_else(|| {
        BleachError::MalformedContainer("missing ZIP End of Central Directory".to_string())
    })?;

    let entry_count = read_u16_le(data, eocd_pos + 10).unwrap_or(0) as usize;
    if entry_count > MAX_ZIP_ENTRIES {
        return Err(BleachError::ZipEntryLimit {
            actual: entry_count,
            limit: MAX_ZIP_ENTRIES,
        });
    }

    let cd_size_u64 = read_u32_le(data, eocd_pos + 12).unwrap_or(0) as u64;
    let cd_offset_u64 = read_u32_le(data, eocd_pos + 16).unwrap_or(0) as u64;
    let cd_end_u64 = cd_offset_u64.saturating_add(cd_size_u64);
    let cd_offset = u64_to_usize_checked(cd_offset_u64, data.len()).ok_or_else(|| {
        BleachError::MalformedContainer("ZIP Central Directory offset out of bounds".to_string())
    })?;
    let cd_end = u64_to_usize_checked(cd_end_u64, data.len()).ok_or_else(|| {
        BleachError::MalformedContainer("ZIP Central Directory out of bounds".to_string())
    })?;

    let mut entries = Vec::with_capacity(entry_count.min(256));
    let mut declared_uncompressed_total: u64 = 0;
    let mut occupied_ranges: Vec<(usize, usize)> = Vec::with_capacity(entry_count.min(256));
    let mut pos = cd_offset;

    for _ in 0..entry_count {
        if pos.saturating_add(46) > cd_end || &data[pos..pos + 4] != b"PK\x01\x02" {
            break;
        }
        let version_made_by = read_u16_le(data, pos + 4).unwrap_or(0);
        let flags = read_u16_le(data, pos + 8).unwrap_or(0);
        let compression_method = read_u16_le(data, pos + 10).unwrap_or(0);
        let mod_time = read_u16_le(data, pos + 12).unwrap_or(0);
        let mod_date = read_u16_le(data, pos + 14).unwrap_or(0);
        let crc32 = read_u32_le(data, pos + 16).unwrap_or(0);
        let comp_size_u64 = read_u32_le(data, pos + 20).unwrap_or(0) as u64;
        let uncomp_size = read_u32_le(data, pos + 24).unwrap_or(0);
        let name_len = read_u16_le(data, pos + 28).unwrap_or(0) as usize;
        let extra_len = read_u16_le(data, pos + 30).unwrap_or(0) as usize;
        let comment_len = read_u16_le(data, pos + 32).unwrap_or(0) as usize;
        let local_off_u64 = read_u32_le(data, pos + 42).unwrap_or(0) as u64;

        let name_end = pos.saturating_add(46).saturating_add(name_len);
        let next_pos = name_end.saturating_add(extra_len).saturating_add(comment_len);
        if next_pos > cd_end {
            break;
        }
        let name = String::from_utf8_lossy(&data[pos + 46..name_end]).to_string();

        // Pre-allocation uncompressed-size budget guard (catches honest zip bombs before inflating!)
        if (uncomp_size as usize) > MAX_OOXML_ENTRY_INFLATED_BYTES {
            return Err(BleachError::DecompressionLimit {
                limit: MAX_OOXML_ENTRY_INFLATED_BYTES,
                context: format!("declared entry size on {name}"),
            });
        }
        declared_uncompressed_total = declared_uncompressed_total.saturating_add(uncomp_size as u64);
        if declared_uncompressed_total > MAX_DECOMPRESSED_BYTES as u64 {
            return Err(BleachError::DecompressionLimit {
                limit: MAX_DECOMPRESSED_BYTES,
                context: format!("declared cumulative uncompressed size at {name}"),
            });
        }

        let mut skipped_reason: Option<String> = None;
        let mut compressed_data = Vec::new();
        let local_off = u64_to_usize_checked(local_off_u64, data.len()).unwrap_or(data.len());

        if local_off.saturating_add(30) > data.len()
            || &data[local_off..local_off + 4] != b"PK\x03\x04"
        {
            skipped_reason = Some("invalid local file header offset/signature".to_string());
        } else {
            let l_flags = read_u16_le(data, local_off + 6).unwrap_or(0);
            let l_name_len = read_u16_le(data, local_off + 26).unwrap_or(0) as u64;
            let l_extra_len = read_u16_le(data, local_off + 28).unwrap_or(0) as u64;
            let data_start_u64 = local_off_u64
                .saturating_add(30)
                .saturating_add(l_name_len)
                .saturating_add(l_extra_len);
            let data_end_u64 = data_start_u64.saturating_add(comp_size_u64);

            let has_zero_dd = ((flags | l_flags) & 0x0008) != 0 && comp_size_u64 == 0 && uncomp_size > 0;
            if has_zero_dd {
                skipped_reason = Some("data-descriptor entry with zero Central Directory compressed size".to_string());
            } else if let (Some(ds), Some(de)) = (
                u64_to_usize_checked(data_start_u64, data.len()),
                u64_to_usize_checked(data_end_u64, data.len()),
            ) {
                let overlaps = de > ds
                    && occupied_ranges
                        .iter()
                        .any(|&(os, oe)| ds < oe && os < de);
                if overlaps {
                    skipped_reason = Some("overlapping ZIP local data range (polyglot/zip-bomb structure)".to_string());
                } else {
                    if de > ds {
                        occupied_ranges.push((ds, de));
                    }
                    compressed_data = data[ds..de].to_vec();
                }
            } else {
                skipped_reason = Some("compressed entry payload extends beyond archive bounds".to_string());
            }
        }

        if let Some(ref reason) = skipped_reason
            && is_primary_ooxml_part(&name)
        {
            return Err(BleachError::MalformedContainer(format!(
                "primary OOXML part '{name}' unreadable: {reason}"
            )));
        }

        entries.push(ZipEntry {
            name,
            compression_method,
            flags,
            crc32,
            mod_time,
            mod_date,
            version_made_by,
            local_header_offset: local_off,
            compressed_data,
            uncompressed_size: uncomp_size,
            extra_len,
            comment_len,
            skipped_reason,
        });

        pos = next_pos;
    }

    let archive_end = eocd_pos.saturating_add(22).saturating_add(archive_comment_len);
    Ok(ParsedZip {
        entries,
        archive_comment_len,
        archive_end,
    })
}

/// Strictly inflate a ZIP entry through the shared `DecompressBudget`.
/// Both Stored (method 0) and Deflate (method 8) charge against per-entry and cumulative caps.
fn inflate_entry(entry: &ZipEntry, budget: &mut DecompressBudget) -> Result<Vec<u8>, BleachError> {
    if let Some(ref reason) = entry.skipped_reason {
        return Err(BleachError::MalformedContainer(format!(
            "entry '{}' skipped: {reason}",
            entry.name
        )));
    }
    match entry.compression_method {
        0 => budget.consume_stored(
            &entry.compressed_data,
            MAX_OOXML_ENTRY_INFLATED_BYTES,
            &entry.name,
        ),
        8 => budget.read_strict(
            DeflateDecoder::new(entry.compressed_data.as_slice()),
            MAX_OOXML_ENTRY_INFLATED_BYTES,
            &entry.name,
        ),
        other => Err(BleachError::MalformedContainer(format!(
            "unsupported ZIP compression method {other} on {}",
            entry.name
        ))),
    }
}

/// Detect OOXML format strictly from ZIP Central Directory entry names (zero inflation).
/// Scans up to the first 64 entries even if `entry_count > MAX_ZIP_ENTRIES` so oversized
/// OOXML bombs route into `inspect_ooxml` and return the typed `ZipEntryLimit` error.
pub fn detect_ooxml_format(data: &[u8]) -> Option<FileFormat> {
    let (eocd_pos, _) = locate_eocd(data)?;
    let entry_count = read_u16_le(data, eocd_pos + 10).unwrap_or(0) as usize;
    let cd_size = read_u32_le(data, eocd_pos + 12).unwrap_or(0) as u64;
    let cd_offset = read_u32_le(data, eocd_pos + 16).unwrap_or(0) as u64;
    let mut pos = u64_to_usize_checked(cd_offset, data.len())?;
    let cd_end = u64_to_usize_checked(cd_offset.saturating_add(cd_size), data.len())?;

    let mut has_content_types = false;
    let mut fmt = None;
    let scan_limit = entry_count.min(MAX_ZIP_ENTRIES);
    for _ in 0..scan_limit {
        if pos.saturating_add(46) > cd_end || &data[pos..pos + 4] != b"PK\x01\x02" {
            break;
        }
        let name_len = read_u16_le(data, pos + 28).unwrap_or(0) as usize;
        let extra_len = read_u16_le(data, pos + 30).unwrap_or(0) as usize;
        let comment_len = read_u16_le(data, pos + 32).unwrap_or(0) as usize;
        let name_end = pos.saturating_add(46).saturating_add(name_len);
        let next_pos = name_end.saturating_add(extra_len).saturating_add(comment_len);
        if next_pos > cd_end {
            break;
        }
        match &data[pos + 46..name_end] {
            b"[Content_Types].xml" => has_content_types = true,
            b"word/document.xml" => fmt = Some(FileFormat::Docx),
            b"xl/workbook.xml" => fmt = Some(FileFormat::Xlsx),
            b"ppt/presentation.xml" => fmt = Some(FileFormat::Pptx),
            _ => {}
        }
        if has_content_types && fmt.is_some() {
            return fmt;
        }
        pos = next_pos;
    }
    if has_content_types { fmt } else { None }
}

/// Cap any extracted XML text value to `MAX_XML_STRING_BYTES` (defense-in-depth, zero entity expansion).
fn cap_xml_slice(raw: &str) -> (&str, bool) {
    if raw.len() <= MAX_XML_STRING_BYTES {
        (raw, false)
    } else {
        let mut end = MAX_XML_STRING_BYTES;
        while end > 0 && !raw.is_char_boundary(end) {
            end -= 1;
        }
        (&raw[..end], true)
    }
}

fn extract_xml_tag_value(xml: &str, tag: &str) -> Option<(String, bool)> {
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let start = xml.find(&open)?;
    let after_open = xml[start..].find('>')? + start + 1;
    let end = xml[after_open..].find(&close)? + after_open;
    let (capped, truncated) = cap_xml_slice(&xml[after_open..end]);
    let val = sanitize_display_string(capped, 180);
    if val.is_empty() {
        None
    } else {
        Some((val, truncated))
    }
}

/// Single-pass linear scan over `word/document.xml` bytes extracting:
/// - `<w:del ...>...</w:del>` deleted draft text snippets (capped at `MAX_XML_STRING_BYTES`, zero entity expansion)
/// - presence of `<w:ins` tracked insertions
/// - presence of `w:rsid` session fingerprints
/// - presence of `<!ENTITY` / `<!DOCTYPE` XML entity declarations
struct WordDocScan {
    deletions: Vec<String>,
    any_truncated: bool,
    has_insertions: bool,
    has_rsid: bool,
    has_dtd_entity: bool,
}

fn scan_word_document_linear(xml: &str) -> WordDocScan {
    let bytes = xml.as_bytes();
    let n = bytes.len();
    let mut scan = WordDocScan {
        deletions: Vec::new(),
        any_truncated: false,
        has_insertions: false,
        has_rsid: false,
        has_dtd_entity: false,
    };

    let mut i = 0usize;
    let mut del_bytes_total = 0usize;
    while i < n {
        match bytes[i] {
            b'<' => {
                if bytes[i..].starts_with(b"<!ENTITY") || bytes[i..].starts_with(b"<!DOCTYPE") {
                    scan.has_dtd_entity = true;
                    i += 8;
                    continue;
                }
                if bytes[i..].starts_with(b"<w:ins")
                    && matches!(bytes.get(i + 6), Some(b' ' | b'>'))
                {
                    scan.has_insertions = true;
                    i += 6;
                    continue;
                }
                if bytes[i..].starts_with(b"<w:del")
                    && matches!(bytes.get(i + 6), Some(b' ' | b'>'))
                    && let Some(end_rel) = xml[i..].find("</w:del>")
                {
                    let block = &xml[i..i + end_rel + 8];
                    if scan.deletions.len() < 20
                        && del_bytes_total < MAX_XML_STRING_BYTES
                        && let Some((txt, trunc)) = extract_xml_tag_value(block, "w:delText")
                    {
                        if trunc {
                            scan.any_truncated = true;
                        }
                        del_bytes_total = del_bytes_total.saturating_add(txt.len());
                        scan.deletions.push(txt);
                    }
                    i += end_rel + 8;
                    continue;
                }
                i += 1;
            }
            b'w' => {
                if !scan.has_rsid && bytes[i..].starts_with(b"w:rsid") {
                    scan.has_rsid = true;
                    i += 6;
                    continue;
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    scan
}

/// Bounded raw printable-ASCII heuristic harvest for `vbaProject.bin` (Task 3).
/// NEVER parses CFB sectors, FAT chains, or directory rings.
/// Limits: runs >= 8 printable ASCII bytes, max 32 runs, max 128 chars/run, <= 4 KiB total.
fn harvest_vba_ascii_runs(raw: &[u8]) -> Vec<String> {
    let mut runs = Vec::new();
    let mut total_bytes = 0usize;
    let mut current = Vec::with_capacity(VBA_HARVEST_MAX_RUN_LEN);

    let flush = |cur: &mut Vec<u8>, runs: &mut Vec<String>, total: &mut usize| {
        if cur.len() >= VBA_HARVEST_MIN_RUN
            && runs.len() < VBA_HARVEST_MAX_RUNS
            && *total < VBA_HARVEST_MAX_TOTAL_BYTES
        {
            let allowed = (VBA_HARVEST_MAX_TOTAL_BYTES - *total).min(cur.len());
            let s = sanitize_display_string(&String::from_utf8_lossy(&cur[..allowed]), VBA_HARVEST_MAX_RUN_LEN);
            if s.len() >= VBA_HARVEST_MIN_RUN {
                *total = total.saturating_add(s.len());
                runs.push(s);
            }
        }
        cur.clear();
    };

    for &b in raw {
        if runs.len() >= VBA_HARVEST_MAX_RUNS || total_bytes >= VBA_HARVEST_MAX_TOTAL_BYTES {
            break;
        }
        if (0x20..=0x7E).contains(&b) {
            if current.len() < VBA_HARVEST_MAX_RUN_LEN {
                current.push(b);
            }
        } else if !current.is_empty() {
            flush(&mut current, &mut runs, &mut total_bytes);
        }
    }
    if !current.is_empty() {
        flush(&mut current, &mut runs, &mut total_bytes);
    }
    runs
}

/// Single-pass-per-stage linear scrub of `word/document.xml`:
/// strips `<w:del ...>...</w:del>`, unwraps `<w:ins ...>`, removes `w:rsid*` attributes,
/// and strips `<!DOCTYPE ...>` / `<!ENTITY ...>` declarations.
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

    // 2. Unwrap <w:ins ...> and </w:ins> tags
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

    // 3. Strip <!DOCTYPE ...> declarations (including internal entity subsets `[...]`)
    let mut no_dtd = String::with_capacity(no_ins.len());
    let mut d = 0usize;
    while let Some(rel) = no_ins[d..].find("<!DOCTYPE") {
        let start = d + rel;
        no_dtd.push_str(&no_ins[d..start]);
        if let Some(bracket_end) = no_ins[start..].find("]>") {
            d = start + bracket_end + 2;
        } else if let Some(gt) = no_ins[start..].find('>') {
            d = start + gt + 1;
        } else {
            d = no_ins.len();
            break;
        }
    }
    no_dtd.push_str(&no_ins[d..]);

    // 4. Strip all w:rsid* attributes regardless of leading whitespace or malformed quotes
    let mut clean = String::with_capacity(no_dtd.len());
    let mut q = 0usize;
    while let Some(rel) = no_dtd[q..].find("w:rsid") {
        let start = q + rel;
        let trim_start = if start > q && no_dtd.as_bytes()[start - 1] == b' ' {
            start - 1
        } else {
            start
        };
        clean.push_str(&no_dtd[q..trim_start]);
        let after_eq = no_dtd[start..].find('"').map(|i| start + i + 1);
        if let Some(val_start) = after_eq
            && let Some(val_end_rel) = no_dtd[val_start..].find('"')
        {
            q = val_start + val_end_rel + 1;
            continue;
        }
        q = start + 6;
    }
    clean.push_str(&no_dtd[q..]);
    clean
}

pub fn inspect_ooxml(data: &[u8], format: FileFormat) -> Result<FileReport, BleachError> {
    let parsed = parse_zip_entries(data)?;
    let mut findings = Vec::new();
    let mut decoded_payloads = Vec::new();
    let mut summary_tags = Vec::new();
    let mut seq = 0usize;
    let mut budget = DecompressBudget::default();

    let mut non_zero_zip_timestamps = 0usize;
    let mut zip_extra_or_comment_entries = 0usize;

    for e in &parsed.entries {
        if let Some(ref reason) = e.skipped_reason {
            seq += 1;
            findings.push(Finding {
                id: format!("xml-{seq:04}"),
                category: "ZIP ANOMALY".to_string(),
                title: format!("Skipped Malformed ZIP Entry ({})", sanitize_display_string(&e.name, 80)),
                detail: reason.clone(),
                severity: Severity::Warning,
                offset: e.local_header_offset,
                length: e.compressed_data.len(),
                hex_excerpt: hex_excerpt(data, e.local_header_offset, 24),
                removable: true,
            });
            continue;
        }

        if e.mod_time != 0
            || (e.mod_date != 0x0021 && e.mod_date != 0)
            || e.version_made_by > 20
            || (e.flags & 0x0008) != 0
        {
            non_zero_zip_timestamps += 1;
        }
        if e.extra_len > 0 || e.comment_len > 0 {
            zip_extra_or_comment_entries += 1;
        }

        // 1. docProps/core.xml
        if e.name == "docProps/core.xml" {
            let bytes = inflate_entry(e, &mut budget)?;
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
                if let Some((val, _)) = extract_xml_tag_value(&xml, tag) {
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
            continue;
        }

        // 2. docProps/app.xml
        if e.name == "docProps/app.xml" {
            let bytes = inflate_entry(e, &mut budget)?;
            let xml = String::from_utf8_lossy(&bytes);
            for (tag, title, sev) in [
                ("Company", "Office Organization / Company", Severity::Critical),
                ("Manager", "Office Manager Name", Severity::Critical),
                ("Application", "Office Authoring Application", Severity::Warning),
                ("TotalTime", "Office Total Editing Time (minutes)", Severity::Warning),
                ("Template", "Office Document Template", Severity::Info),
            ] {
                if let Some((val, _)) = extract_xml_tag_value(&xml, tag) {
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
            continue;
        }

        // 3. Custom properties & thumbnails
        if e.name == "docProps/custom.xml" {
            let _ = inflate_entry(e, &mut budget)?;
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
            continue;
        }

        if e.name.starts_with("docProps/thumbnail.") {
            seq += 1;
            findings.push(Finding {
                id: format!("xml-{seq:04}"),
                category: "THUMBNAIL".to_string(),
                title: format!("Embedded Document Preview Thumbnail ({})", e.name),
                detail: format!(
                    "{} bytes (may show earlier unredacted page preview)",
                    e.uncompressed_size
                ),
                severity: Severity::Critical,
                offset: e.local_header_offset,
                length: e.compressed_data.len(),
                hex_excerpt: hex_excerpt(data, e.local_header_offset, 24),
                removable: true,
            });
            continue;
        }

        // 4. Reviewer Comments
        if e.name.contains("comments") && e.name.ends_with(".xml") {
            let _ = inflate_entry(e, &mut budget)?;
            seq += 1;
            if !summary_tags.iter().any(|t| t == "COMMENTS") {
                summary_tags.push("COMMENTS".to_string());
            }
            findings.push(Finding {
                id: format!("xml-{seq:04}"),
                category: "COMMENTS".to_string(),
                title: format!("Embedded Reviewer Comments ({})", e.name),
                detail: format!(
                    "{} bytes of reviewer comments & author attributions",
                    e.uncompressed_size
                ),
                severity: Severity::Critical,
                offset: e.local_header_offset,
                length: e.compressed_data.len(),
                hex_excerpt: hex_excerpt(data, e.local_header_offset, 24),
                removable: true,
            });
            continue;
        }

        // 5. VBA Macros — detect & bounded 4 KiB ASCII heuristic ONLY (NEVER parse CFB!)
        if is_vba_or_bin_part(&e.name) {
            let raw_vba = inflate_entry(e, &mut budget)?;
            let runs = harvest_vba_ascii_runs(&raw_vba);
            let detail = if runs.is_empty() {
                format!(
                    "{} bytes of VBA/binary macro payload (detected & stripped; not CFB-parsed)",
                    raw_vba.len()
                )
            } else {
                format!(
                    "{} bytes — heuristic raw ASCII runs (not CFB-parsed): {}",
                    raw_vba.len(),
                    sanitize_display_string(&runs.join(" | "), 220)
                )
            };
            seq += 1;
            if !summary_tags.iter().any(|t| t == "VBA MACROS") {
                summary_tags.push("VBA MACROS".to_string());
            }
            findings.push(Finding {
                id: format!("xml-{seq:04}"),
                category: "ACTIVE SCRIPT".to_string(),
                title: format!("Embedded VBA Macro Binary ({})", e.name),
                detail,
                severity: Severity::Critical,
                offset: e.local_header_offset,
                length: e.compressed_data.len(),
                hex_excerpt: hex_excerpt(data, e.local_header_offset, 24),
                removable: true,
            });
            continue;
        }

        // 6. Word document.xml — single-pass linear scan, zero entity expansion
        if e.name == "word/document.xml" {
            let bytes = inflate_entry(e, &mut budget)?;
            let xml = String::from_utf8_lossy(&bytes);
            let scan = scan_word_document_linear(&xml);
            if scan.has_dtd_entity {
                seq += 1;
                findings.push(Finding {
                    id: format!("xml-{seq:04}"),
                    category: "XML DTD/ENTITY".to_string(),
                    title: "XML DOCTYPE / Entity Declaration (Not Expanded)".to_string(),
                    detail: "Entity definitions are never expanded and external DTDs are never fetched; stripped on scrub.".to_string(),
                    severity: Severity::Critical,
                    offset: e.local_header_offset,
                    length: e.compressed_data.len(),
                    hex_excerpt: hex_excerpt(data, e.local_header_offset, 24),
                    removable: true,
                });
            }
            if !scan.deletions.is_empty() {
                seq += 1;
                if !summary_tags.iter().any(|t| t == "TRACKED DELETIONS") {
                    summary_tags.push("TRACKED DELETIONS".to_string());
                }
                let joined = scan.deletions.join(" | ");
                let suffix = if scan.any_truncated {
                    " [truncated at 256 KiB cap]"
                } else {
                    ""
                };
                findings.push(Finding {
                    id: format!("xml-{seq:04}"),
                    category: "TRACKED CHANGES".to_string(),
                    title: format!(
                        "Deleted Draft Text Still Embedded ({} <w:del> spans)",
                        scan.deletions.len()
                    ),
                    detail: format!("{}{suffix}", sanitize_display_string(&joined, 220)),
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
            if scan.has_insertions {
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
            if scan.has_rsid {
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
            continue;
        }

        // Charge all remaining archive entries through the cumulative DecompressBudget
        // so zip bombs hiding inside arbitrary entries (e.g., word/media/bomb.bin) are caught!
        let _ = inflate_entry(e, &mut budget)?;
    }

    if non_zero_zip_timestamps > 0 || zip_extra_or_comment_entries > 0 || parsed.archive_comment_len > 0 {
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

    if parsed.archive_end < data.len() {
        let trail = &data[parsed.archive_end..];
        seq += 1;
        summary_tags.push("TRAILING PAYLOAD".to_string());
        findings.push(Finding {
            id: format!("xml-{seq:04}"),
            category: "STEGANOGRAPHY".to_string(),
            title: "Trailing Bytes Appended After OOXML ZIP End".to_string(),
            detail: format!("{} unexpected trailing bytes after EOCD", trail.len()),
            severity: Severity::Critical,
            offset: parsed.archive_end,
            length: trail.len(),
            hex_excerpt: hex_excerpt(data, parsed.archive_end, 28),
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

pub(crate) fn write_sterile_zip(files: &[(String, Vec<u8>)]) -> Vec<u8> {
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

        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0x0021u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(raw_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(&payload);

        cd.extend_from_slice(b"PK\x01\x02");
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&method.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0x0021u16.to_le_bytes());
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(raw_bytes.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&local_offset.to_le_bytes());
        cd.extend_from_slice(name_bytes);
    }

    let cd_offset = out.len() as u32;
    let cd_size = cd.len() as u32;
    let count = files.len() as u16;
    out.extend_from_slice(&cd);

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
    let parsed = parse_zip_entries(data)?;
    let mut budget = DecompressBudget::default();
    let mut clean_files: Vec<(String, Vec<u8>)> = Vec::with_capacity(parsed.entries.len());

    let empty_core = b"<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><cp:coreProperties xmlns:cp=\"http://schemas.openxmlformats.org/package/2006/metadata/core-properties\"/>";
    let empty_app = b"<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><Properties xmlns=\"http://schemas.openxmlformats.org/officeDocument/2006/extended-properties\"/>";

    for e in &parsed.entries {
        if e.skipped_reason.is_some() {
            continue;
        }
        if e.name == "docProps/custom.xml"
            || e.name.starts_with("docProps/thumbnail.")
            || (e.name.contains("comments") && e.name.ends_with(".xml"))
            || is_vba_or_bin_part(&e.name)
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

        let raw = inflate_entry(e, &mut budget)?;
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
            "Rebuilt sterile OOXML ZIP with normalized timestamps (1980-01-01), stripped docProps (core/app/custom/thumbnail), reviewer comments, VBA macros, XML DTDs, tracked deletions (<w:del>), tracked insertion authors (<w:ins>), and w:rsid* session fingerprints.".to_string(),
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
    if out.len() > 14 {
        out[10] = 0x42;
        out[11] = 0x55;
    }
    out.extend_from_slice(b"DOCX-TRAILING-TAG");
    out
}

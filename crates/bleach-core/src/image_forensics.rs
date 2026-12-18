use crate::{
    BitPlaneStats, BleachError, DecompressBudget, DecodedPayload, FileFormat, FileReport, Finding,
    MAX_DECOMPRESSED_BYTES, MAX_IMAGE_PIXELS, ScrubOptions, Severity, fill_csprng,
    finalize_report, hex_excerpt, sanitize_display_string,
};
use flate2::read::ZlibDecoder;
use image::codecs::jpeg::JpegEncoder;
use image::codecs::png::{CompressionType, FilterType, PngEncoder};
use image::{ColorType, DynamicImage, ImageEncoder, ImageReader, Limits};
use std::collections::BTreeSet;
use std::io::Cursor;

#[derive(Default)]
struct ExifParseResult {
    orientation: Option<u16>,
    summary_tags: Vec<String>,
}

fn read_u16(data: &[u8], off: usize, le: bool) -> Option<u16> {
    let b = data.get(off..off.checked_add(2)?)?;
    Some(if le {
        u16::from_le_bytes([b[0], b[1]])
    } else {
        u16::from_be_bytes([b[0], b[1]])
    })
}

fn read_u32(data: &[u8], off: usize, le: bool) -> Option<u32> {
    let b = data.get(off..off.checked_add(4)?)?;
    Some(if le {
        u32::from_le_bytes([b[0], b[1], b[2], b[3]])
    } else {
        u32::from_be_bytes([b[0], b[1], b[2], b[3]])
    })
}

fn exif_type_size(ty: u16) -> usize {
    match ty {
        1 | 2 | 6 | 7 => 1,
        3 | 8 => 2,
        4 | 9 | 11 => 4,
        5 | 10 | 12 => 8,
        _ => 0,
    }
}

fn read_exif_ascii(tiff: &[u8], val_off: usize, count: usize) -> Option<String> {
    let capped = count.min(512);
    let slice = tiff.get(val_off..val_off.checked_add(capped)?)?;
    let trimmed = slice.split(|&b| b == 0).next().unwrap_or(slice);
    let s = sanitize_display_string(&String::from_utf8_lossy(trimmed), 220);
    if s.is_empty() { None } else { Some(s) }
}

fn read_exif_rationals(tiff: &[u8], val_off: usize, count: usize, le: bool) -> Option<Vec<f64>> {
    if count == 0 || count > 16 {
        return None;
    }
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let base = val_off.checked_add(i.checked_mul(8)?)?;
        let num = read_u32(tiff, base, le)? as f64;
        let den = read_u32(tiff, base.checked_add(4)?, le)? as f64;
        if den == 0.0 {
            return None;
        }
        out.push(num / den);
    }
    Some(out)
}

#[allow(clippy::too_many_arguments)]
fn parse_exif_ifd(
    tiff: &[u8],
    tiff_base_offset: usize,
    ifd_off: usize,
    le: bool,
    kind: &str,
    depth: usize,
    visited: &mut BTreeSet<usize>,
    findings: &mut Vec<Finding>,
    seq: &mut usize,
    res: &mut ExifParseResult,
) {
    if depth > 4 || !visited.insert(ifd_off) {
        return;
    }
    let Some(entry_count) = read_u16(tiff, ifd_off, le) else {
        return;
    };
    let capped_entries = (entry_count as usize).min(128);

    let mut gps_lat_ref: Option<String> = None;
    let mut gps_lon_ref: Option<String> = None;
    let mut gps_lat: Option<Vec<f64>> = None;
    let mut gps_lon: Option<Vec<f64>> = None;
    let mut gps_alt: Option<f64> = None;
    let mut gps_date: Option<String> = None;

    for i in 0..capped_entries {
        let Some(entry_off) = ifd_off
            .checked_add(2)
            .and_then(|v| v.checked_add(i.checked_mul(12)?))
        else {
            break;
        };
        if entry_off + 12 > tiff.len() {
            break;
        }
        let Some(tag) = read_u16(tiff, entry_off, le) else {
            break;
        };
        let Some(ty) = read_u16(tiff, entry_off + 2, le) else {
            break;
        };
        let Some(count) = read_u32(tiff, entry_off + 4, le) else {
            break;
        };
        let unit = exif_type_size(ty) as u128;
        let total_bytes_u128 = (count as u128).saturating_mul(unit);
        let val_off_u128 = if total_bytes_u128 <= 4 {
            (entry_off + 8) as u128
        } else {
            match read_u32(tiff, entry_off + 8, le) {
                Some(o) => o as u128,
                None => continue,
            }
        };
        if val_off_u128.saturating_add(total_bytes_u128.min(65_536)) > tiff.len() as u128 {
            continue;
        }
        let val_off = val_off_u128 as usize;
        let total_bytes = total_bytes_u128.min(usize::MAX as u128) as usize;

        if kind == "IFD0" && tag == 0x8769 {
            if let Some(sub) = read_u32(tiff, entry_off + 8, le) {
                parse_exif_ifd(
                    tiff,
                    tiff_base_offset,
                    sub as usize,
                    le,
                    "ExifIFD",
                    depth + 1,
                    visited,
                    findings,
                    seq,
                    res,
                );
            }
            continue;
        }
        if kind == "IFD0" && tag == 0x8825 {
            if let Some(sub) = read_u32(tiff, entry_off + 8, le) {
                parse_exif_ifd(
                    tiff,
                    tiff_base_offset,
                    sub as usize,
                    le,
                    "GPS",
                    depth + 1,
                    visited,
                    findings,
                    seq,
                    res,
                );
            }
            continue;
        }

        if kind == "GPS" {
            match tag {
                0x0001 => gps_lat_ref = read_exif_ascii(tiff, val_off, count as usize),
                0x0002 => gps_lat = read_exif_rationals(tiff, val_off, count as usize, le),
                0x0003 => gps_lon_ref = read_exif_ascii(tiff, val_off, count as usize),
                0x0004 => gps_lon = read_exif_rationals(tiff, val_off, count as usize, le),
                0x0006 => {
                    if let Some(vals) = read_exif_rationals(tiff, val_off, 1, le) {
                        gps_alt = vals.first().copied();
                    }
                }
                0x001D => gps_date = read_exif_ascii(tiff, val_off, count as usize),
                _ => {}
            }
            continue;
        }

        if kind == "IFD0" && tag == 0x0112 && ty == 3 {
            res.orientation = read_u16(tiff, val_off, le);
        }

        let tag_meta: Option<(&'static str, Severity, &'static str)> = match tag {
            0x010F => Some(("EXIF Camera Make", Severity::Warning, "EXIF")),
            0x0110 => Some(("EXIF Camera Model", Severity::Warning, "EXIF")),
            0x0131 => Some(("EXIF Software", Severity::Warning, "EXIF")),
            0x0132 => Some(("EXIF Modify Date", Severity::Warning, "EXIF")),
            0x013B => Some(("EXIF Artist / Author", Severity::Critical, "EXIF")),
            0x8298 => Some(("EXIF Copyright", Severity::Warning, "EXIF")),
            0x010E => Some(("EXIF Image Description", Severity::Warning, "EXIF")),
            0x9003 => Some(("EXIF Original Capture Timestamp", Severity::Warning, "EXIF")),
            0x9004 => Some(("EXIF Digitized Timestamp", Severity::Info, "EXIF")),
            0xA431 => Some(("EXIF Camera Body Serial Number", Severity::Critical, "EXIF")),
            0xA433 => Some(("EXIF Lens Make", Severity::Warning, "EXIF")),
            0xA434 => Some(("EXIF Lens Model", Severity::Warning, "EXIF")),
            0xA435 => Some(("EXIF Lens Serial Number", Severity::Critical, "EXIF")),
            0x9286 => Some(("EXIF User Comment", Severity::Warning, "EXIF")),
            0x927C => Some(("EXIF Camera MakerNote (Proprietary Sensor/Shutter Data)", Severity::Critical, "EXIF")),
            0x02BC => Some(("TIFF Embedded Adobe XMP Metadata (Tag 0x02BC)", Severity::Critical, "XMP")),
            0x83BB => Some(("TIFF Embedded IPTC Metadata (Tag 0x83BB)", Severity::Warning, "IPTC")),
            0x8773 => Some(("TIFF Embedded ICC Color Profile (Tag 0x8773)", Severity::Info, "ICC")),
            _ => None,
        };

        if let Some((title, severity, category)) = tag_meta {
            let value = if tag == 0x927C {
                Some(format!("Proprietary camera MakerNote blob ({total_bytes} bytes — may embed internal serial & shutter count)"))
            } else if tag == 0x02BC {
                tiff.get(val_off..val_off.saturating_add(total_bytes.min(8192)).min(tiff.len()))
                    .map(|raw| extract_xmp_summary(&String::from_utf8_lossy(raw)))
                    .filter(|s| !s.is_empty())
            } else if tag == 0x83BB || tag == 0x8773 {
                Some(format!("{total_bytes} bytes of embedded metadata"))
            } else if ty == 2 {
                read_exif_ascii(tiff, val_off, count as usize)
            } else if tag == 0x9286 {
                // UserComment often starts with 8-byte charset prefix (e.g. "ASCII\0\0\0")
                let capped = (count as usize).min(512);
                tiff.get(val_off..val_off.saturating_add(capped).min(tiff.len()))
                    .map(|raw| {
                        let body = if raw.len() > 8 && raw.starts_with(b"ASCII") {
                            &raw[8..]
                        } else {
                            raw
                        };
                        sanitize_display_string(&String::from_utf8_lossy(body), 200)
                    })
                    .filter(|s| !s.is_empty())
            } else {
                None
            };

            if let Some(val) = value {
                *seq += 1;
                if matches!(tag, 0xA431 | 0xA435) && !res.summary_tags.iter().any(|t| t == "CAMERA SERIAL") {
                    res.summary_tags.push("CAMERA SERIAL".to_string());
                }
                if matches!(tag, 0x010F | 0x0110) && !res.summary_tags.iter().any(|t| t == "EXIF DEVICE") {
                    res.summary_tags.push("EXIF DEVICE".to_string());
                }
                findings.push(Finding {
                    id: format!("img-{:04}", *seq),
                    category: category.to_string(),
                    title: title.to_string(),
                    detail: val,
                    severity,
                    offset: tiff_base_offset.saturating_add(val_off),
                    length: total_bytes.max(1),
                    hex_excerpt: hex_excerpt(tiff, val_off, total_bytes.min(24)),
                    removable: true,
                });
            }
        }
    }

    // Check for IFD1 embedded thumbnail pointer right after IFD0 entries!
    if kind == "IFD0" {
        let next_ifd_ptr_off = ifd_off
            .saturating_add(2)
            .saturating_add(capped_entries.saturating_mul(12));
        if let Some(ifd1_off) = read_u32(tiff, next_ifd_ptr_off, le) {
            let ifd1 = ifd1_off as usize;
            if ifd1 > 8 && ifd1 + 2 <= tiff.len()
                && let Some(thumb_entries) = read_u16(tiff, ifd1, le)
                    && thumb_entries > 0 {
                        *seq += 1;
                        if !res.summary_tags.iter().any(|t| t == "EXIF THUMBNAIL") {
                            res.summary_tags.push("EXIF THUMBNAIL".to_string());
                        }
                        findings.push(Finding {
                            id: format!("img-{:04}", *seq),
                            category: "EXIF".to_string(),
                            title: "EXIF Embedded Thumbnail (IFD1)".to_string(),
                            detail: format!("Embedded IFD1 thumbnail directory ({thumb_entries} tags — may retain uncropped original image)"),
                            severity: Severity::Critical,
                            offset: tiff_base_offset.saturating_add(ifd1),
                            length: 2 + (thumb_entries as usize).min(64) * 12,
                            hex_excerpt: hex_excerpt(tiff, ifd1, 24),
                            removable: true,
                        });
                    }
        }
    }

    if kind == "GPS"
        && let (Some(lat), Some(lon)) = (gps_lat, gps_lon)
            && lat.len() >= 3 && lon.len() >= 3 {
                let lat_deg = lat[0] + lat[1] / 60.0 + lat[2] / 3600.0;
                let lon_deg = lon[0] + lon[1] / 60.0 + lon[2] / 3600.0;
                let lat_r = gps_lat_ref.unwrap_or_else(|| "N".to_string());
                let lon_r = gps_lon_ref.unwrap_or_else(|| "E".to_string());
                let mut coord = format!("{lat_deg:.6}° {lat_r}, {lon_deg:.6}° {lon_r}");
                if let Some(alt) = gps_alt {
                    coord.push_str(&format!(" (alt {alt:.1}m)"));
                }
                if let Some(date) = gps_date {
                    coord.push_str(&format!(" [{date}]"));
                }
                *seq += 1;
                res.summary_tags.push("GPS LOCATION".to_string());
                findings.push(Finding {
                    id: format!("img-{:04}", *seq),
                    category: "GPS".to_string(),
                    title: "EXIF GPS Coordinates".to_string(),
                    detail: coord,
                    severity: Severity::Critical,
                    offset: tiff_base_offset.saturating_add(ifd_off),
                    length: 12 * capped_entries.max(1),
                    hex_excerpt: hex_excerpt(tiff, ifd_off, 24),
                    removable: true,
                });
            }
}

fn parse_exif_tiff(
    tiff: &[u8],
    base_offset: usize,
    findings: &mut Vec<Finding>,
    seq: &mut usize,
) -> ExifParseResult {
    let mut res = ExifParseResult::default();
    if tiff.len() < 8 {
        return res;
    }
    let le = match &tiff[0..2] {
        b"II" => true,
        b"MM" => false,
        _ => return res,
    };
    if read_u16(tiff, 2, le) != Some(42) {
        return res;
    }
    let Some(ifd0) = read_u32(tiff, 4, le) else {
        return res;
    };
    let mut visited = BTreeSet::new();
    parse_exif_ifd(
        tiff,
        base_offset,
        ifd0 as usize,
        le,
        "IFD0",
        0,
        &mut visited,
        findings,
        seq,
        &mut res,
    );
    res
}

fn extract_xmp_summary(xml: &str) -> String {
    let keys = [
        "xmp:CreatorTool",
        "dc:creator",
        "photoshop:AuthorsPosition",
        "xmpMM:DocumentID",
        "xmpMM:InstanceID",
        "tiff:Make",
        "tiff:Model",
        "exif:GPSLatitude",
        "c2pa:",
    ];
    let mut parts = Vec::new();
    for key in keys {
        if let Some(idx) = xml.find(key) {
            let snippet = sanitize_display_string(&xml[idx..], 100);
            parts.push(snippet);
            if parts.len() >= 3 {
                break;
            }
        }
    }
    if parts.is_empty() {
        sanitize_display_string(xml, 180)
    } else {
        parts.join(" | ")
    }
}

fn inspect_trailing_bytes(
    data: &[u8],
    end_offset: usize,
    container: &str,
    findings: &mut Vec<Finding>,
    decoded_payloads: &mut Vec<DecodedPayload>,
    summary_tags: &mut Vec<String>,
    seq: &mut usize,
) {
    if end_offset < data.len() {
        let trailing = &data[end_offset..];
        *seq += 1;
        summary_tags.push("TRAILING PAYLOAD".to_string());

        let magic_note = if trailing.starts_with(b"PK\x03\x04") {
            " (contains embedded ZIP archive header!)"
        } else if trailing.starts_with(b"%PDF-") {
            " (contains embedded PDF header!)"
        } else if trailing.starts_with(b"\x89PNG") {
            " (contains embedded PNG header!)"
        } else {
            ""
        };

        findings.push(Finding {
            id: format!("img-{:04}", *seq),
            category: "STEGANOGRAPHY".to_string(),
            title: format!("Trailing Data Appended After {container} EOF"),
            detail: format!(
                "{} unexpected trailing bytes after container end marker{}",
                trailing.len(),
                magic_note
            ),
            severity: Severity::Critical,
            offset: end_offset,
            length: trailing.len(),
            hex_excerpt: hex_excerpt(data, end_offset, 32),
            removable: true,
        });

        // If trailing payload contains readable UTF-8/ASCII, surface it as a decoded hidden payload
        let sample = &trailing[..trailing.len().min(512)];
        if let Ok(text) = std::str::from_utf8(sample) {
            let printable = text
                .chars()
                .filter(|c| c.is_ascii_graphic() || *c == ' ' || *c == '\n')
                .count();
            if printable >= 4 && printable * 100 >= text.chars().count().max(1) * 70 {
                decoded_payloads.push(DecodedPayload {
                    scheme: format!("{container} Post-EOF Appended Payload"),
                    decoded_text: sanitize_display_string(text, 240),
                    hex_bytes: hex::encode(&sample[..sample.len().min(64)]),
                    byte_len: trailing.len(),
                    offset: end_offset,
                    confidence: "EXACT".to_string(),
                });
            }
        }
    }
}

fn inspect_png(
    data: &[u8],
    findings: &mut Vec<Finding>,
    decoded_payloads: &mut Vec<DecodedPayload>,
    summary_tags: &mut Vec<String>,
    seq: &mut usize,
) -> Option<u16> {
    let mut orientation = None;
    let mut pos = 8usize;
    let mut iend_end: Option<usize> = None;
    let mut budget = DecompressBudget::default();

    while pos + 12 <= data.len() {
        let len = u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]) as usize;
        let ctype = &data[pos + 4..pos + 8];
        let data_start = pos + 8;
        let Some(data_end) = data_start.checked_add(len) else {
            break;
        };
        let Some(chunk_end) = data_end.checked_add(4) else {
            break;
        };
        if chunk_end > data.len() {
            *seq += 1;
            findings.push(Finding {
                id: format!("img-{:04}", *seq),
                category: "CONTAINER".to_string(),
                title: "Truncated PNG Chunk".to_string(),
                detail: format!("Chunk declares {len} bytes beyond file end"),
                severity: Severity::Warning,
                offset: pos,
                length: data.len().saturating_sub(pos),
                hex_excerpt: hex_excerpt(data, pos, 24),
                removable: true,
            });
            break;
        }
        let payload = &data[data_start..data_end];
        let type_str = String::from_utf8_lossy(ctype).to_string();

        match ctype {
            b"IHDR" | b"IDAT" | b"PLTE" | b"tRNS" => {}
            b"IEND" => {
                iend_end = Some(chunk_end);
                break;
            }
            b"eXIf" => {
                let res = parse_exif_tiff(payload, data_start, findings, seq);
                orientation = orientation.or(res.orientation);
                for tag in res.summary_tags {
                    if !summary_tags.contains(&tag) {
                        summary_tags.push(tag);
                    }
                }
                *seq += 1;
                findings.push(Finding {
                    id: format!("img-{:04}", *seq),
                    category: "EXIF".to_string(),
                    title: "PNG eXIf Metadata Chunk".to_string(),
                    detail: format!("Raw EXIF TIFF container ({len} bytes)"),
                    severity: Severity::Warning,
                    offset: pos,
                    length: len + 12,
                    hex_excerpt: hex_excerpt(data, pos, 24),
                    removable: true,
                });
            }
            b"tEXt" => {
                let mut parts = payload.splitn(2, |&b| b == 0);
                let kw = sanitize_display_string(
                    &String::from_utf8_lossy(parts.next().unwrap_or(&[])),
                    64,
                );
                let val = sanitize_display_string(
                    &String::from_utf8_lossy(parts.next().unwrap_or(&[])),
                    240,
                );
                *seq += 1;
                if !summary_tags.iter().any(|t| t == "PNG TEXT") {
                    summary_tags.push("PNG TEXT".to_string());
                }
                findings.push(Finding {
                    id: format!("img-{:04}", *seq),
                    category: "PNG CHUNK".to_string(),
                    title: format!("PNG tEXt Chunk ({kw})"),
                    detail: val,
                    severity: Severity::Warning,
                    offset: pos,
                    length: len + 12,
                    hex_excerpt: hex_excerpt(data, pos, 24),
                    removable: true,
                });
            }
            b"zTXt" => {
                if let Some(nul) = payload.iter().position(|&b| b == 0) {
                    let kw = sanitize_display_string(&String::from_utf8_lossy(&payload[..nul]), 64);
                    let compressed = payload.get(nul + 2..).unwrap_or(&[]);
                    let inflated = budget.read_bounded(ZlibDecoder::new(compressed), MAX_DECOMPRESSED_BYTES);
                    let val = sanitize_display_string(&String::from_utf8_lossy(&inflated), 240);
                    *seq += 1;
                    if !summary_tags.iter().any(|t| t == "PNG TEXT") {
                        summary_tags.push("PNG TEXT".to_string());
                    }
                    findings.push(Finding {
                        id: format!("img-{:04}", *seq),
                        category: "PNG CHUNK".to_string(),
                        title: format!("PNG zTXt Compressed Text ({kw})"),
                        detail: if val.is_empty() {
                            format!("Compressed metadata ({len} bytes)")
                        } else {
                            val
                        },
                        severity: Severity::Warning,
                        offset: pos,
                        length: len + 12,
                        hex_excerpt: hex_excerpt(data, pos, 24),
                        removable: true,
                    });
                }
            }
            b"iTXt" => {
                // PNG iTXt layout: keyword\0 compression_flag(1) compression_method(1) lang_tag\0 translated_kw\0 text
                let nul1 = payload.iter().position(|&b| b == 0).unwrap_or(payload.len());
                let kw = sanitize_display_string(&String::from_utf8_lossy(&payload[..nul1]), 64);
                let comp_flag = payload.get(nul1 + 1).copied().unwrap_or(0);
                let comp_method = payload.get(nul1 + 2).copied().unwrap_or(0);
                let mut text_bytes = payload;
                if let Some(after_flags) = payload.get(nul1 + 3..)
                    && let Some(n2) = after_flags.iter().position(|&b| b == 0)
                        && let Some(after_lang) = after_flags.get(n2 + 1..)
                            && let Some(n3) = after_lang.iter().position(|&b| b == 0) {
                                text_bytes = after_lang.get(n3 + 1..).unwrap_or(&[]);
                            }
                let decoded_buf: Vec<u8> = if comp_flag == 1 && comp_method == 0 {
                    budget.read_bounded(ZlibDecoder::new(text_bytes), MAX_DECOMPRESSED_BYTES)
                } else {
                    text_bytes.to_vec()
                };
                let decoded_str = String::from_utf8_lossy(&decoded_buf);
                let is_xmp = kw.contains("XMP") || decoded_str.contains("x:xmpmeta") || decoded_str.contains("rdf:RDF");
                let text_preview = if is_xmp {
                    if !summary_tags.iter().any(|t| t == "XMP") {
                        summary_tags.push("XMP".to_string());
                    }
                    extract_xmp_summary(&decoded_str)
                } else {
                    sanitize_display_string(&decoded_str, 220)
                };
                *seq += 1;
                findings.push(Finding {
                    id: format!("img-{:04}", *seq),
                    category: if is_xmp { "XMP" } else { "PNG CHUNK" }.to_string(),
                    title: format!("PNG iTXt International Text ({kw})"),
                    detail: text_preview,
                    severity: if is_xmp { Severity::Critical } else { Severity::Warning },
                    offset: pos,
                    length: len + 12,
                    hex_excerpt: hex_excerpt(data, pos, 24),
                    removable: true,
                });
            }
            b"iCCP" => {
                let name = payload
                    .split(|&b| b == 0)
                    .next()
                    .map(|b| sanitize_display_string(&String::from_utf8_lossy(b), 64))
                    .unwrap_or_else(|| "unnamed".to_string());
                *seq += 1;
                if !summary_tags.iter().any(|t| t == "ICC PROFILE") {
                    summary_tags.push("ICC PROFILE".to_string());
                }
                findings.push(Finding {
                    id: format!("img-{:04}", *seq),
                    category: "ICC".to_string(),
                    title: "Embedded ICC Color Profile".to_string(),
                    detail: format!("Profile '{name}' ({len} bytes — can fingerprint display/OS/device)"),
                    severity: Severity::Info,
                    offset: pos,
                    length: len + 12,
                    hex_excerpt: hex_excerpt(data, pos, 24),
                    removable: true,
                });
            }
            b"tIME" if payload.len() == 7 => {
                let year = u16::from_be_bytes([payload[0], payload[1]]);
                *seq += 1;
                findings.push(Finding {
                    id: format!("img-{:04}", *seq),
                    category: "TIMESTAMP".to_string(),
                    title: "PNG tIME Last-Modification Timestamp".to_string(),
                    detail: format!(
                        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
                        year, payload[2], payload[3], payload[4], payload[5], payload[6]
                    ),
                    severity: Severity::Warning,
                    offset: pos,
                    length: len + 12,
                    hex_excerpt: hex_excerpt(data, pos, 19),
                    removable: true,
                });
            }
            b"caBX" => {
                *seq += 1;
                if !summary_tags.iter().any(|t| t == "C2PA") {
                    summary_tags.push("C2PA".to_string());
                }
                findings.push(Finding {
                    id: format!("img-{:04}", *seq),
                    category: "C2PA".to_string(),
                    title: "C2PA / Content Credentials Manifest (caBX)".to_string(),
                    detail: format!(
                        "Cryptographic provenance / CAI manifest ({len} bytes) — {}",
                        sanitize_display_string(&String::from_utf8_lossy(payload), 140)
                    ),
                    severity: Severity::Critical,
                    offset: pos,
                    length: len + 12,
                    hex_excerpt: hex_excerpt(data, pos, 28),
                    removable: true,
                });
            }
            _ => {
                // Any other ancillary chunk (pHYs, cHRM, gAMA, sRGB, unknown)
                let is_c2pa = payload.windows(4).any(|w| w == b"c2pa" || w == b"jumb");
                *seq += 1;
                if is_c2pa && !summary_tags.iter().any(|t| t == "C2PA") {
                    summary_tags.push("C2PA".to_string());
                }
                findings.push(Finding {
                    id: format!("img-{:04}", *seq),
                    category: if is_c2pa { "C2PA" } else { "PNG CHUNK" }.to_string(),
                    title: format!("Ancillary PNG Chunk '{type_str}'"),
                    detail: format!("{len} bytes of non-pixel metadata/display parameters"),
                    severity: if is_c2pa { Severity::Critical } else { Severity::Info },
                    offset: pos,
                    length: len + 12,
                    hex_excerpt: hex_excerpt(data, pos, 24),
                    removable: true,
                });
            }
        }

        pos = chunk_end;
    }

    if let Some(end) = iend_end {
        inspect_trailing_bytes(data, end, "PNG", findings, decoded_payloads, summary_tags, seq);
    }

    orientation
}

fn inspect_jpeg(
    data: &[u8],
    findings: &mut Vec<Finding>,
    decoded_payloads: &mut Vec<DecodedPayload>,
    summary_tags: &mut Vec<String>,
    seq: &mut usize,
) -> Option<u16> {
    let mut orientation = None;
    let mut pos = 2usize;
    let mut eoi_end: Option<usize> = None;

    while pos + 1 < data.len() {
        // Advance to next 0xFF marker prefix
        if data[pos] != 0xFF {
            pos += 1;
            continue;
        }
        while pos < data.len() && data[pos] == 0xFF {
            pos += 1;
        }
        if pos >= data.len() {
            break;
        }
        let marker = data[pos];
        let marker_offset = pos.saturating_sub(1);
        pos += 1;

        if marker == 0xD9 {
            eoi_end = Some(pos);
            break;
        }
        if marker == 0x00 || marker == 0x01 || (0xD0..=0xD8).contains(&marker) {
            continue;
        }
        if pos + 2 > data.len() {
            break;
        }
        let seg_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
        if seg_len < 2 || pos + seg_len > data.len() {
            break;
        }
        let seg_data_start = pos + 2;
        let seg_data = &data[seg_data_start..pos + seg_len];

        match marker {
            0xE1 => {
                // APP1: EXIF or XMP
                if seg_data.starts_with(b"Exif\0\0") {
                    let tiff = &seg_data[6..];
                    let res = parse_exif_tiff(tiff, seg_data_start + 6, findings, seq);
                    orientation = orientation.or(res.orientation);
                    for tag in res.summary_tags {
                        if !summary_tags.contains(&tag) {
                            summary_tags.push(tag);
                        }
                    }
                    *seq += 1;
                    findings.push(Finding {
                        id: format!("img-{:04}", *seq),
                        category: "EXIF".to_string(),
                        title: "JPEG APP1 EXIF Segment".to_string(),
                        detail: format!("EXIF metadata container ({seg_len} bytes)"),
                        severity: Severity::Warning,
                        offset: marker_offset,
                        length: seg_len + 2,
                        hex_excerpt: hex_excerpt(data, marker_offset, 24),
                        removable: true,
                    });
                } else if seg_data.starts_with(b"http://ns.adobe.com/xap/1.0/\0") {
                    let xml = String::from_utf8_lossy(&seg_data[29..]);
                    *seq += 1;
                    if !summary_tags.iter().any(|t| t == "XMP") {
                        summary_tags.push("XMP".to_string());
                    }
                    findings.push(Finding {
                        id: format!("img-{:04}", *seq),
                        category: "XMP".to_string(),
                        title: "JPEG APP1 Adobe XMP Metadata".to_string(),
                        detail: extract_xmp_summary(&xml),
                        severity: Severity::Critical,
                        offset: marker_offset,
                        length: seg_len + 2,
                        hex_excerpt: hex_excerpt(data, marker_offset, 24),
                        removable: true,
                    });
                } else {
                    *seq += 1;
                    findings.push(Finding {
                        id: format!("img-{:04}", *seq),
                        category: "JPEG APP".to_string(),
                        title: "JPEG APP1 Custom Segment".to_string(),
                        detail: sanitize_display_string(&String::from_utf8_lossy(seg_data), 160),
                        severity: Severity::Warning,
                        offset: marker_offset,
                        length: seg_len + 2,
                        hex_excerpt: hex_excerpt(data, marker_offset, 24),
                        removable: true,
                    });
                }
            }
            0xE2 => {
                let is_icc = seg_data.starts_with(b"ICC_PROFILE\0");
                *seq += 1;
                if is_icc && !summary_tags.iter().any(|t| t == "ICC PROFILE") {
                    summary_tags.push("ICC PROFILE".to_string());
                }
                findings.push(Finding {
                    id: format!("img-{:04}", *seq),
                    category: if is_icc { "ICC" } else { "JPEG APP" }.to_string(),
                    title: if is_icc {
                        "JPEG APP2 ICC Color Profile".to_string()
                    } else {
                        "JPEG APP2 Segment".to_string()
                    },
                    detail: format!("{seg_len} bytes of color/profile metadata"),
                    severity: Severity::Info,
                    offset: marker_offset,
                    length: seg_len + 2,
                    hex_excerpt: hex_excerpt(data, marker_offset, 24),
                    removable: true,
                });
            }
            0xEB => {
                // APP11: JUMBF / C2PA Content Credentials
                let is_c2pa = seg_data.windows(4).any(|w| w == b"c2pa" || w == b"jumb" || w == b"c2ma");
                *seq += 1;
                if is_c2pa && !summary_tags.iter().any(|t| t == "C2PA") {
                    summary_tags.push("C2PA".to_string());
                }
                findings.push(Finding {
                    id: format!("img-{:04}", *seq),
                    category: if is_c2pa { "C2PA" } else { "JPEG APP" }.to_string(),
                    title: if is_c2pa {
                        "C2PA / JUMBF Content Credentials (APP11)".to_string()
                    } else {
                        "JPEG APP11 Segment".to_string()
                    },
                    detail: format!(
                        "{seg_len} bytes — {}",
                        sanitize_display_string(&String::from_utf8_lossy(seg_data), 160)
                    ),
                    severity: if is_c2pa { Severity::Critical } else { Severity::Warning },
                    offset: marker_offset,
                    length: seg_len + 2,
                    hex_excerpt: hex_excerpt(data, marker_offset, 28),
                    removable: true,
                });
            }
            0xED => {
                // APP13: Photoshop IRB / IPTC
                *seq += 1;
                if !summary_tags.iter().any(|t| t == "IPTC") {
                    summary_tags.push("IPTC".to_string());
                }
                findings.push(Finding {
                    id: format!("img-{:04}", *seq),
                    category: "IPTC".to_string(),
                    title: "JPEG APP13 Photoshop / IPTC Metadata".to_string(),
                    detail: format!(
                        "IPTC/IRB block ({seg_len} bytes) — {}",
                        sanitize_display_string(&String::from_utf8_lossy(seg_data), 160)
                    ),
                    severity: Severity::Warning,
                    offset: marker_offset,
                    length: seg_len + 2,
                    hex_excerpt: hex_excerpt(data, marker_offset, 24),
                    removable: true,
                });
            }
            0xE3..=0xEA | 0xEC | 0xEE..=0xEF => {
                let app_num = marker - 0xE0;
                // Standard Adobe APP14 color-transform marker (12 bytes) is structural, skip noise if minimal
                if !(marker == 0xEE && seg_data.starts_with(b"Adobe") && seg_data.len() == 12) {
                    *seq += 1;
                    findings.push(Finding {
                        id: format!("img-{:04}", *seq),
                        category: "JPEG APP".to_string(),
                        title: format!("JPEG APP{app_num} Application Segment"),
                        detail: format!(
                            "{seg_len} bytes — {}",
                            sanitize_display_string(&String::from_utf8_lossy(seg_data), 140)
                        ),
                        severity: Severity::Warning,
                        offset: marker_offset,
                        length: seg_len + 2,
                        hex_excerpt: hex_excerpt(data, marker_offset, 24),
                        removable: true,
                    });
                }
            }
            0xFE => {
                // COM comment
                let comment = sanitize_display_string(&String::from_utf8_lossy(seg_data), 240);
                *seq += 1;
                if !summary_tags.iter().any(|t| t == "JPEG COMMENT") {
                    summary_tags.push("JPEG COMMENT".to_string());
                }
                findings.push(Finding {
                    id: format!("img-{:04}", *seq),
                    category: "COMMENT".to_string(),
                    title: "JPEG COM Embedded Comment".to_string(),
                    detail: comment,
                    severity: Severity::Warning,
                    offset: marker_offset,
                    length: seg_len + 2,
                    hex_excerpt: hex_excerpt(data, marker_offset, 24),
                    removable: true,
                });
            }
            0xDA => {
                // Start of Scan: skip header then scan entropy-coded data to next real marker
                pos += seg_len;
                while pos + 1 < data.len() {
                    if data[pos] == 0xFF {
                        let next = data[pos + 1];
                        if next == 0x00 || (0xD0..=0xD7).contains(&next) {
                            pos += 2;
                            continue;
                        }
                        break;
                    }
                    pos += 1;
                }
                continue;
            }
            _ => {}
        }

        pos += seg_len;
    }

    if let Some(end) = eoi_end {
        inspect_trailing_bytes(data, end, "JPEG", findings, decoded_payloads, summary_tags, seq);
    }

    orientation
}

fn inspect_webp(
    data: &[u8],
    findings: &mut Vec<Finding>,
    decoded_payloads: &mut Vec<DecodedPayload>,
    summary_tags: &mut Vec<String>,
    seq: &mut usize,
) -> Option<u16> {
    let mut orientation = None;
    if data.len() < 12 {
        return None;
    }
    let declared_size = u32::from_le_bytes([data[4], data[5], data[6], data[7]]) as usize;
    let riff_end = declared_size.saturating_add(8).min(data.len());
    let mut pos = 12usize;

    while pos + 8 <= riff_end {
        let fourcc = &data[pos..pos + 4];
        let chunk_len = u32::from_le_bytes([data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]]) as usize;
        let payload_start = pos + 8;
        let Some(payload_end) = payload_start.checked_add(chunk_len) else {
            break;
        };
        if payload_end > data.len() {
            break;
        }
        let payload = &data[payload_start..payload_end];
        let tag_str = String::from_utf8_lossy(fourcc).to_string();

        match fourcc {
            b"VP8 " | b"VP8L" | b"VP8X" | b"ALPH" => {}
            b"ANIM" => {
                *seq += 1;
                findings.push(Finding {
                    id: format!("img-{:04}", *seq),
                    category: "WEBP".to_string(),
                    title: "Animated WebP Container (ANIM)".to_string(),
                    detail: "Pixel re-synthesis flattens animated WebP to a sterile single-frame image".to_string(),
                    severity: Severity::Info,
                    offset: pos,
                    length: chunk_len + 8,
                    hex_excerpt: hex_excerpt(data, pos, 16),
                    removable: true,
                });
            }
            b"ANMF" => {}
            b"EXIF" => {
                let tiff = if payload.starts_with(b"Exif\0\0") {
                    &payload[6..]
                } else {
                    payload
                };
                let res = parse_exif_tiff(tiff, payload_start, findings, seq);
                orientation = orientation.or(res.orientation);
                for t in res.summary_tags {
                    if !summary_tags.contains(&t) {
                        summary_tags.push(t);
                    }
                }
                *seq += 1;
                findings.push(Finding {
                    id: format!("img-{:04}", *seq),
                    category: "EXIF".to_string(),
                    title: "WebP EXIF Chunk".to_string(),
                    detail: format!("Embedded EXIF metadata ({chunk_len} bytes)"),
                    severity: Severity::Warning,
                    offset: pos,
                    length: chunk_len + 8,
                    hex_excerpt: hex_excerpt(data, pos, 24),
                    removable: true,
                });
            }
            b"XMP " => {
                *seq += 1;
                if !summary_tags.iter().any(|t| t == "XMP") {
                    summary_tags.push("XMP".to_string());
                }
                findings.push(Finding {
                    id: format!("img-{:04}", *seq),
                    category: "XMP".to_string(),
                    title: "WebP XMP Metadata Chunk".to_string(),
                    detail: extract_xmp_summary(&String::from_utf8_lossy(payload)),
                    severity: Severity::Critical,
                    offset: pos,
                    length: chunk_len + 8,
                    hex_excerpt: hex_excerpt(data, pos, 24),
                    removable: true,
                });
            }
            b"ICCP" => {
                *seq += 1;
                if !summary_tags.iter().any(|t| t == "ICC PROFILE") {
                    summary_tags.push("ICC PROFILE".to_string());
                }
                findings.push(Finding {
                    id: format!("img-{:04}", *seq),
                    category: "ICC".to_string(),
                    title: "WebP ICC Color Profile".to_string(),
                    detail: format!("Embedded ICC profile ({chunk_len} bytes)"),
                    severity: Severity::Info,
                    offset: pos,
                    length: chunk_len + 8,
                    hex_excerpt: hex_excerpt(data, pos, 24),
                    removable: true,
                });
            }
            _ => {
                let is_c2pa = fourcc == b"C2PA" || payload.windows(4).any(|w| w == b"c2pa" || w == b"jumb");
                *seq += 1;
                if is_c2pa && !summary_tags.iter().any(|t| t == "C2PA") {
                    summary_tags.push("C2PA".to_string());
                }
                findings.push(Finding {
                    id: format!("img-{:04}", *seq),
                    category: if is_c2pa { "C2PA" } else { "WEBP CHUNK" }.to_string(),
                    title: format!("WebP Metadata Chunk '{tag_str}'"),
                    detail: format!("{chunk_len} bytes of non-image metadata"),
                    severity: if is_c2pa { Severity::Critical } else { Severity::Warning },
                    offset: pos,
                    length: chunk_len + 8,
                    hex_excerpt: hex_excerpt(data, pos, 24),
                    removable: true,
                });
            }
        }

        // RIFF chunks are padded to even byte boundaries
        pos = payload_end.saturating_add(chunk_len & 1);
    }

    if declared_size.saturating_add(8) < data.len() {
        inspect_trailing_bytes(
            data,
            declared_size + 8,
            "WebP",
            findings,
            decoded_payloads,
            summary_tags,
            seq,
        );
    }

    orientation
}

fn decode_image_bounded(data: &[u8], format: FileFormat) -> Result<DynamicImage, BleachError> {
    let img_fmt = match format {
        FileFormat::Png => image::ImageFormat::Png,
        FileFormat::Jpeg => image::ImageFormat::Jpeg,
        FileFormat::Webp => image::ImageFormat::WebP,
        FileFormat::Tiff => image::ImageFormat::Tiff,
        _ => return Err(BleachError::UnsupportedFormat),
    };

    let mut reader = ImageReader::with_format(Cursor::new(data), img_fmt);
    let mut limits = Limits::default();
    limits.max_image_width = Some(16_384);
    limits.max_image_height = Some(16_384);
    limits.max_alloc = Some(192 * 1024 * 1024);
    reader.limits(limits);

    let (w, h) = reader
        .into_dimensions()
        .map_err(|e| BleachError::DecodeError(e.to_string()))?;
    if (w as u64).saturating_mul(h as u64) > MAX_IMAGE_PIXELS {
        return Err(BleachError::ImageTooLarge { width: w, height: h });
    }

    let mut reader2 = ImageReader::with_format(Cursor::new(data), img_fmt);
    let mut limits2 = Limits::default();
    limits2.max_image_width = Some(16_384);
    limits2.max_image_height = Some(16_384);
    limits2.max_alloc = Some(192 * 1024 * 1024);
    reader2.limits(limits2);

    reader2
        .decode()
        .map_err(|e| BleachError::DecodeError(e.to_string()))
}

fn compute_bit_plane_stats(img: &DynamicImage) -> BitPlaneStats {
    let rgba = img.to_rgba8();
    let (w, h) = rgba.dimensions();
    let raw = rgba.as_raw();
    let total_pixels = (w as usize).saturating_mul(h as usize);
    let stride = (total_pixels / 65_536).max(1);

    let mut r_ones = 0u64;
    let mut g_ones = 0u64;
    let mut b_ones = 0u64;
    let mut transitions = 0u64;
    let mut prev_r_lsb = 0u8;
    let mut sampled = 0u64;
    let mut hist = [0u64; 256];

    for p in (0..total_pixels).step_by(stride) {
        let base = p * 4;
        let r = raw[base];
        let g = raw[base + 1];
        let b = raw[base + 2];
        let r_lsb = r & 1;
        r_ones += r_lsb as u64;
        g_ones += (g & 1) as u64;
        b_ones += (b & 1) as u64;
        if sampled > 0 && r_lsb != prev_r_lsb {
            transitions += 1;
        }
        prev_r_lsb = r_lsb;
        hist[r as usize] += 1;
        sampled += 1;
    }

    let denom = sampled.max(1) as f64;
    let r_ratio = ((r_ones as f64 / denom) * 1000.0).round() / 1000.0;
    let g_ratio = ((g_ones as f64 / denom) * 1000.0).round() / 1000.0;
    let b_ratio = ((b_ones as f64 / denom) * 1000.0).round() / 1000.0;
    let trans_rate = ((transitions as f64 / sampled.saturating_sub(1).max(1) as f64) * 1000.0).round() / 1000.0;

    // Pairs-of-values (PoV) chi-square statistic on R channel pairs (2k, 2k+1)
    let mut chi_sq = 0.0f64;
    let mut active_pairs = 0u32;
    for k in 0..128 {
        let even = hist[2 * k] as f64;
        let odd = hist[2 * k + 1] as f64;
        let avg = (even + odd) * 0.5;
        if avg >= 5.0 {
            chi_sq += ((even - avg).powi(2) + (odd - avg).powi(2)) / avg;
            active_pairs += 1;
        }
    }
    let normalized_chi = if active_pairs > 0 {
        ((chi_sq / active_pairs as f64) * 1000.0).round() / 1000.0
    } else {
        0.0
    };

    // Flag suspiciously uniform 50/50 LSB noise with very low PoV chi-square on lossless images
    let suspicious_lsb = active_pairs >= 16
        && (r_ratio - 0.5).abs() < 0.015
        && (g_ratio - 0.5).abs() < 0.015
        && trans_rate > 0.48
        && normalized_chi < 0.35;

    let note = if suspicious_lsb {
        "Unusually uniform 50/50 RGB LSB distribution & low PoV chi-square (consistent with LSB steganography or random dithering).".to_string()
    } else {
        format!(
            "RGB LSB balance R={r_ratio:.3} G={g_ratio:.3} B={b_ratio:.3}, transition={trans_rate:.3}, PoV-chi2={normalized_chi:.3}."
        )
    };

    BitPlaneStats {
        width: w,
        height: h,
        r_lsb_ones_ratio: r_ratio,
        g_lsb_ones_ratio: g_ratio,
        b_lsb_ones_ratio: b_ratio,
        r_lsb_transition_rate: trans_rate,
        chi_square_uniformity: normalized_chi,
        suspicious_lsb,
        note,
    }
}

fn apply_exif_orientation(img: DynamicImage, orientation: Option<u16>) -> DynamicImage {
    match orientation.unwrap_or(1) {
        2 => img.fliph(),
        3 => img.rotate180(),
        4 => img.flipv(),
        5 => img.rotate90().fliph(),
        6 => img.rotate90(),
        7 => img.rotate270().fliph(),
        8 => img.rotate270(),
        _ => img,
    }
}

pub fn inspect_image(data: &[u8], format: FileFormat) -> Result<FileReport, BleachError> {
    let mut findings = Vec::new();
    let mut decoded_payloads = Vec::new();
    let mut summary_tags = Vec::new();
    let mut seq = 0usize;

    match format {
        FileFormat::Png => {
            inspect_png(data, &mut findings, &mut decoded_payloads, &mut summary_tags, &mut seq);
        }
        FileFormat::Jpeg => {
            inspect_jpeg(data, &mut findings, &mut decoded_payloads, &mut summary_tags, &mut seq);
        }
        FileFormat::Webp => {
            inspect_webp(data, &mut findings, &mut decoded_payloads, &mut summary_tags, &mut seq);
        }
        FileFormat::Tiff => {
            let res = parse_exif_tiff(data, 0, &mut findings, &mut seq);
            for t in res.summary_tags {
                if !summary_tags.contains(&t) {
                    summary_tags.push(t);
                }
            }
        }
        _ => return Err(BleachError::UnsupportedFormat),
    }

    let bit_plane = decode_image_bounded(data, format)
        .ok()
        .map(|img| compute_bit_plane_stats(&img));

    Ok(finalize_report(
        format,
        data,
        findings,
        decoded_payloads,
        bit_plane,
        summary_tags,
    ))
}

pub fn scrub_image(
    data: &[u8],
    format: FileFormat,
    options: ScrubOptions,
) -> Result<(Vec<u8>, FileFormat, Vec<String>), BleachError> {
    scrub_filtered(data, format, options, None)
}

pub(crate) fn scrub_filtered(
    data: &[u8],
    format: FileFormat,
    options: ScrubOptions,
    filter: Option<crate::ImageFilter>,
) -> Result<(Vec<u8>, FileFormat, Vec<String>), BleachError> {
    // Parse orientation before decoding so we bake visual rotation into raw pixels
    let mut dummy_findings = Vec::new();
    let mut dummy_payloads = Vec::new();
    let mut dummy_tags = Vec::new();
    let mut dummy_seq = 0usize;
    let orientation = match format {
        FileFormat::Png => inspect_png(
            data,
            &mut dummy_findings,
            &mut dummy_payloads,
            &mut dummy_tags,
            &mut dummy_seq,
        ),
        FileFormat::Jpeg => inspect_jpeg(
            data,
            &mut dummy_findings,
            &mut dummy_payloads,
            &mut dummy_tags,
            &mut dummy_seq,
        ),
        FileFormat::Webp => inspect_webp(
            data,
            &mut dummy_findings,
            &mut dummy_payloads,
            &mut dummy_tags,
            &mut dummy_seq,
        ),
        FileFormat::Tiff => {
            parse_exif_tiff(data, 0, &mut dummy_findings, &mut dummy_seq).orientation
        }
        _ => return Err(BleachError::UnsupportedFormat),
    };

    let decoded = decode_image_bounded(data, format)?;
    let oriented = apply_exif_orientation(decoded, orientation);
    let mut rgba = oriented.to_rgba8();
    let (w, h) = rgba.dimensions();

    // Purge covert RGB smuggling hidden inside fully transparent (alpha == 0) pixels
    let mut alpha_zero_wiped = 0usize;
    for px in rgba.as_mut().as_chunks_mut::<4>().0 {
        if px[3] == 0 && (px[0] != 0 || px[1] != 0 || px[2] != 0) {
            px[0] = 0;
            px[1] = 0;
            px[2] = 0;
            alpha_zero_wiped += 1;
        }
    }

    let mut notes = vec![format!(
        "Decoded {w}x{h} raw pixel buffer and re-synthesized fresh container (all metadata chunks, EXIF/XMP/IPTC/ICC/C2PA & trailing bytes destroyed)."
    )];
    if alpha_zero_wiped > 0 {
        notes.push(format!(
            "Zeroed covert RGB payload values inside {alpha_zero_wiped} fully transparent (alpha=0) pixels."
        ));
    }

    if let Some(o) = orientation
        && (2..=8).contains(&o) {
            notes.push(format!("Baked EXIF orientation ({o}) directly into pixel matrix."));
        }

    if options.prnu_perturbation {
        // Fail-closed CSPRNG calibrated micro-perturbation (±2 RGB channels) to disrupt
        // camera PRNU sensor fingerprints and exact perceptual hashes while keeping PSNR > 44 dB.
        let mut seed = [0u8; 32];
        fill_csprng(&mut seed)?;
        let mut state0 = u64::from_le_bytes([
            seed[0], seed[1], seed[2], seed[3], seed[4], seed[5], seed[6], seed[7],
        ]) | 1;
        let mut state1 = u64::from_le_bytes([
            seed[8], seed[9], seed[10], seed[11], seed[12], seed[13], seed[14], seed[15],
        ]) | 1;
        let raw = rgba.as_mut();
        for px in raw.as_chunks_mut::<4>().0 {
            // Fast xorshift128+ keyed from fail-closed CSPRNG seed
            let mut s1 = state0;
            let s0 = state1;
            state0 = s0;
            s1 ^= s1 << 23;
            s1 ^= s1 >> 17;
            s1 ^= s0 ^ (s0 >> 26);
            state1 = s1;
            let rnd = s0.wrapping_add(s1);
            for (ch, channel) in px.iter_mut().enumerate().take(3) {
                let delta = ((rnd >> (ch * 8)) % 5) as i16 - 2; // [-2, +2]
                *channel = (*channel as i16 + delta).clamp(0, 255) as u8;
            }
        }
        notes.push("Applied CSPRNG-seeded ±2 LSB calibrated pixel perturbation to disrupt PRNU sensor & perceptual-hash fingerprints.".to_string());
    }

    let output_format = if let Some(apply) = filter {
        notes.push(apply(&mut rgba)?);
        FileFormat::Png
    } else if options.prefer_jpeg || format == FileFormat::Jpeg {
        FileFormat::Jpeg
    } else {
        FileFormat::Png
    };

    let mut out = Vec::new();
    match output_format {
        FileFormat::Jpeg => {
            let quality = if options.uniform_encoder {
                notes.push("Re-encoded JPEG with deterministic quality (92) (--uniform-encoder).".to_string());
                92u8
            } else {
                // Randomize JPEG quality across 13 buckets [85..=97] via fail-closed CSPRNG
                // to widen encoder-fingerprint variance across exports.
                let mut q_rand = [0u8; 1];
                fill_csprng(&mut q_rand)?;
                let q = 85 + (q_rand[0] % 13);
                notes.push(format!(
                    "Re-encoded JPEG with CSPRNG-jittered quality ({q}) to reduce uniform encoder fingerprinting."
                ));
                q
            };
            let rgb = DynamicImage::ImageRgba8(rgba).to_rgb8();
            let mut enc = JpegEncoder::new_with_quality(&mut out, quality);
            enc.encode(rgb.as_raw(), w, h, ColorType::Rgb8.into())
                .map_err(|e| BleachError::EncodeError(e.to_string()))?;
        }
        _ => {
            let enc = PngEncoder::new_with_quality(
                &mut out,
                CompressionType::Default,
                FilterType::Adaptive,
            );
            enc.write_image(rgba.as_raw(), w, h, ColorType::Rgba8.into())
                .map_err(|e| BleachError::EncodeError(e.to_string()))?;
        }
    }

    Ok((out, output_format, notes))
}

use crate::{FileFormat, FileReport, Finding};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::f64::consts::PI;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProvenanceClass {
    OrganicInteractive,
    MixedOrInconclusive,
    ProgrammaticOrScrubbed,
    SyntheticConfirmed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignalDirection {
    Automated,
    Organic,
    Neutral,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvenanceSignal {
    pub id: String,
    pub direction: SignalDirection,
    pub weight: i8,
    pub title: String,
    pub evidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvenanceAnalysis {
    pub classification: ProvenanceClass,
    pub automation_score: u8,
    pub summary: String,
    pub signals: Vec<ProvenanceSignal>,
}

/// Standard Annex K IJG JPEG luminance quantization table at Q=50.
const IJG_STD_LUMA_Q50: [u8; 64] = [
    16, 11, 10, 16, 24, 40, 51, 61, 12, 12, 14, 19, 26, 58, 60, 55, 14, 13, 16, 24, 40, 57, 69,
    56, 14, 17, 22, 29, 51, 87, 80, 62, 18, 22, 37, 56, 68, 109, 103, 77, 24, 35, 55, 64, 81, 104,
    113, 92, 49, 64, 78, 87, 103, 121, 120, 101, 72, 92, 95, 98, 112, 100, 103, 99,
];

/// Compute deterministic, evidence-backed authoring kinematics & provenance analysis
/// from raw container bytes and parsed report metadata. Zero network, zero ML black-box guessing.
pub fn analyze_provenance(
    format: FileFormat,
    data: &[u8],
    report: &FileReport,
) -> ProvenanceAnalysis {
    let mut signals: Vec<ProvenanceSignal> = Vec::new();
    let mut confirmed_synthetic = false;

    match format {
        FileFormat::Docx | FileFormat::Xlsx | FileFormat::Pptx => {
            analyze_ooxml_kinematics(format, data, &mut signals);
        }
        FileFormat::Pdf => {
            analyze_pdf_kinematics(data, &report.findings, &mut signals);
        }
        FileFormat::Png | FileFormat::Jpeg | FileFormat::Webp | FileFormat::Tiff => {
            analyze_image_kinematics(
                format,
                data,
                report,
                &mut signals,
                &mut confirmed_synthetic,
            );
        }
        FileFormat::Wav | FileFormat::Mp3 | FileFormat::Flac | FileFormat::Mp4 => {
            analyze_audio_kinematics(format, data, &report.findings, &mut signals);
        }
        FileFormat::Unknown => {}
    }

    // Score baseline is 50 (neutral); signals shift it cleanly inside [0, 100].
    let raw_sum: i32 = 50 + signals.iter().map(|s| s.weight as i32).sum::<i32>();
    let automation_score = raw_sum.clamp(0, 100) as u8;

    let classification = if confirmed_synthetic {
        ProvenanceClass::SyntheticConfirmed
    } else if automation_score >= 65 {
        ProvenanceClass::ProgrammaticOrScrubbed
    } else if automation_score <= 35 {
        ProvenanceClass::OrganicInteractive
    } else {
        ProvenanceClass::MixedOrInconclusive
    };

    let summary = match classification {
        ProvenanceClass::SyntheticConfirmed => format!(
            "Explicit synthetic/AI generator signature detected (kinematics score {automation_score}/100 across {} measured signals).",
            signals.len()
        ),
        ProvenanceClass::ProgrammaticOrScrubbed => format!(
            "Container kinematics match programmatic generation or post-scrubbed output (score {automation_score}/100; low interactive edit entropy)."
        ),
        ProvenanceClass::OrganicInteractive => format!(
            "Container exhibits interactive authoring or physical capture kinematics (score {automation_score}/100 across {} measured signals).",
            signals.len()
        ),
        ProvenanceClass::MixedOrInconclusive => format!(
            "Mixed or insufficient kinematic signals to distinguish interactive vs. programmatic authoring (score {automation_score}/100)."
        ),
    };

    ProvenanceAnalysis {
        classification,
        automation_score,
        summary,
        signals,
    }
}

fn push_signal(
    signals: &mut Vec<ProvenanceSignal>,
    id: &str,
    direction: SignalDirection,
    weight: i8,
    title: &str,
    evidence: String,
) {
    signals.push(ProvenanceSignal {
        id: id.to_string(),
        direction,
        weight,
        title: title.to_string(),
        evidence,
    });
}

// ---------------------------------------------------------------------------
// OOXML (DOCX / XLSX / PPTX) Kinematics
// ---------------------------------------------------------------------------

fn find_eocd(data: &[u8]) -> Option<usize> {
    if data.len() < 22 {
        return None;
    }
    let min_pos = data.len().saturating_sub(65_557);
    let mut i = data.len() - 22;
    loop {
        if &data[i..i + 4] == b"PK\x05\x06" {
            return Some(i);
        }
        if i == min_pos {
            break;
        }
        i -= 1;
    }
    None
}

fn dos_timestamp_to_approx_seconds(date: u16, time: u16) -> u64 {
    let year = ((date >> 9) & 0x7F) as u64;
    let month = ((date >> 5) & 0x0F).clamp(1, 12) as u64;
    let day = (date & 0x1F).clamp(1, 31) as u64;
    let hour = ((time >> 11) & 0x1F).min(23) as u64;
    let min = ((time >> 5) & 0x3F).min(59) as u64;
    let sec = ((time & 0x1F) * 2).min(59) as u64;
    ((((year * 372 + (month - 1) * 31 + (day - 1)) * 24 + hour) * 60 + min) * 60) + sec
}

fn read_ooxml_entry_bounded(
    data: &[u8],
    local_off: usize,
    method: u16,
    comp_size: usize,
    budget: &mut crate::DecompressBudget,
) -> Option<Vec<u8>> {
    if local_off.saturating_add(30) > data.len() || &data[local_off..local_off + 4] != b"PK\x03\x04" {
        return None;
    }
    let name_len = u16::from_le_bytes([data[local_off + 26], data[local_off + 27]]) as usize;
    let extra_len = u16::from_le_bytes([data[local_off + 28], data[local_off + 29]]) as usize;
    let start = local_off.checked_add(30)?.checked_add(name_len)?.checked_add(extra_len)?;
    let end = start.checked_add(comp_size)?;
    if end > data.len() {
        return None;
    }
    let slice = &data[start..end];
    match method {
        0 => budget.consume_stored(slice, 512 * 1024, "provenance_ooxml").ok(),
        8 => {
            let dec = flate2::read::DeflateDecoder::new(slice);
            budget.read_strict(dec, 512 * 1024, "provenance_ooxml").ok()
        }
        _ => None,
    }
}

fn extract_xml_tag_value(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}");
    let idx = xml.find(&open)?;
    let rest = &xml[idx + open.len()..];
    let gt = rest.find('>')?;
    let after_open = &rest[gt + 1..];
    let close = format!("</{tag}>");
    let end = after_open.find(&close)?;
    Some(after_open[..end].trim().to_string())
}

fn analyze_ooxml_kinematics(format: FileFormat, data: &[u8], signals: &mut Vec<ProvenanceSignal>) {
    let Some(eocd) = find_eocd(data) else {
        return;
    };
    let entry_count = u16::from_le_bytes([data[eocd + 10], data[eocd + 11]]) as usize;
    let cd_size =
        u32::from_le_bytes([data[eocd + 12], data[eocd + 13], data[eocd + 14], data[eocd + 15]])
            as usize;
    let cd_off =
        u32::from_le_bytes([data[eocd + 16], data[eocd + 17], data[eocd + 18], data[eocd + 19]])
            as usize;
    let Some(cd_end) = cd_off.checked_add(cd_size) else {
        return;
    };
    if cd_end > data.len() || entry_count > 4096 {
        return;
    }

    let mut pos = cd_off;
    let mut mtimes: Vec<u64> = Vec::new();
    let mut epoch_1980_count = 0usize;
    let mut entry_names: Vec<String> = Vec::new();
    let mut core_xml: Option<String> = None;
    let mut app_xml: Option<String> = None;
    let mut doc_xml: Option<String> = None;
    let mut budget = crate::DecompressBudget::default();

    for _ in 0..entry_count {
        if pos.saturating_add(46) > cd_end || &data[pos..pos + 4] != b"PK\x01\x02" {
            break;
        }
        let method = u16::from_le_bytes([data[pos + 10], data[pos + 11]]);
        let mod_time = u16::from_le_bytes([data[pos + 12], data[pos + 13]]);
        let mod_date = u16::from_le_bytes([data[pos + 14], data[pos + 15]]);
        let comp_size =
            u32::from_le_bytes([data[pos + 20], data[pos + 21], data[pos + 22], data[pos + 23]])
                as usize;
        let name_len = u16::from_le_bytes([data[pos + 28], data[pos + 29]]) as usize;
        let extra_len = u16::from_le_bytes([data[pos + 30], data[pos + 31]]) as usize;
        let comment_len = u16::from_le_bytes([data[pos + 32], data[pos + 33]]) as usize;
        let local_off =
            u32::from_le_bytes([data[pos + 42], data[pos + 43], data[pos + 44], data[pos + 45]])
                as usize;

        let Some(name_end) = pos.checked_add(46).and_then(|v| v.checked_add(name_len)) else {
            break;
        };
        if name_end > cd_end {
            break;
        }
        let name = String::from_utf8_lossy(&data[pos + 46..name_end]).to_string();
        if mod_time == 0 && (mod_date == 0 || mod_date == 0x0021) {
            epoch_1980_count += 1;
        }
        mtimes.push(dos_timestamp_to_approx_seconds(mod_date, mod_time));

        if name == "docProps/core.xml" && core_xml.is_none() {
            if let Some(b) = read_ooxml_entry_bounded(data, local_off, method, comp_size, &mut budget)
            {
                core_xml = Some(String::from_utf8_lossy(&b).into_owned());
            }
        } else if name == "docProps/app.xml" && app_xml.is_none() {
            if let Some(b) = read_ooxml_entry_bounded(data, local_off, method, comp_size, &mut budget)
            {
                app_xml = Some(String::from_utf8_lossy(&b).into_owned());
            }
        } else if name == "word/document.xml"
            && doc_xml.is_none()
            && let Some(b) = read_ooxml_entry_bounded(data, local_off, method, comp_size, &mut budget)
        {
            doc_xml = Some(String::from_utf8_lossy(&b).into_owned());
        }

        entry_names.push(name);
        let Some(next_pos) = name_end.checked_add(extra_len).and_then(|v| v.checked_add(comment_len))
        else {
            break;
        };
        pos = next_pos;
    }

    // 1. ZIP timestamp clustering kinematics
    if mtimes.len() >= 2 {
        let min_t = *mtimes.iter().min().unwrap_or(&0);
        let max_t = *mtimes.iter().max().unwrap_or(&0);
        let span = max_t.saturating_sub(min_t);
        let distinct: BTreeSet<u64> = mtimes.iter().copied().collect();
        if epoch_1980_count == mtimes.len() {
            push_signal(
                signals,
                "ooxml.epoch_zero_mtimes",
                SignalDirection::Automated,
                22,
                "ZIP Member Timestamps Normalized to 1980 Epoch",
                format!(
                    "{}/{} archive members carry 1980-01-01 00:00 DOS timestamps (typical of scripted packagers or sanitized output)",
                    epoch_1980_count,
                    mtimes.len()
                ),
            );
        } else if span <= 2 && mtimes.len() >= 3 {
            push_signal(
                signals,
                "ooxml.clustered_zip_mtimes",
                SignalDirection::Automated,
                16,
                "All ZIP Members Stamped Within <=2s Burst",
                format!(
                    "{} archive members share {} distinct timestamp(s) across a {span}s window",
                    mtimes.len(),
                    distinct.len()
                ),
            );
        } else if span >= 120 && distinct.len() >= 3 {
            push_signal(
                signals,
                "ooxml.staggered_zip_mtimes",
                SignalDirection::Organic,
                -18,
                "Staggered Multi-Session ZIP Member Timestamps",
                format!(
                    "{} distinct member timestamps spanning {}s across {} archive parts",
                    distinct.len(),
                    span,
                    mtimes.len()
                ),
            );
        }
    }

    // 2. Authoring boilerplate completeness (Word/Excel/PowerPoint GUI emits rich companion parts)
    if format == FileFormat::Docx {
        let has_styles = entry_names.iter().any(|n| n == "word/styles.xml");
        let has_fonts = entry_names.iter().any(|n| n == "word/fontTable.xml");
        let has_theme = entry_names.iter().any(|n| n.starts_with("word/theme/"));
        let has_settings = entry_names.iter().any(|n| n == "word/settings.xml");
        let boilerplate_hits =
            usize::from(has_styles) + usize::from(has_fonts) + usize::from(has_theme) + usize::from(has_settings);
        if boilerplate_hits <= 1 && entry_names.len() <= 8 {
            push_signal(
                signals,
                "ooxml.minimal_boilerplate",
                SignalDirection::Automated,
                18,
                "Minimal Scripted OOXML Package Skeleton",
                format!(
                    "Only {} archive parts and {}/4 standard Word GUI companion files (styles/fontTable/theme/settings)",
                    entry_names.len(),
                    boilerplate_hits
                ),
            );
        } else if boilerplate_hits >= 3 {
            push_signal(
                signals,
                "ooxml.full_office_boilerplate",
                SignalDirection::Organic,
                -12,
                "Standard Office GUI Companion Parts Present",
                format!(
                    "{}/4 Office GUI companion parts present across {} archive entries",
                    boilerplate_hits,
                    entry_names.len()
                ),
            );
        }
    }

    // 3. Core/App time-to-complexity & programmatic generator signatures
    if let Some(ref core) = core_xml {
        let created = extract_xml_tag_value(core, "dcterms:created");
        let modified = extract_xml_tag_value(core, "dcterms:modified");
        let revision = extract_xml_tag_value(core, "cp:revision")
            .and_then(|v| v.parse::<u32>().ok());
        if let (Some(c), Some(m)) = (created.as_deref(), modified.as_deref()) {
            if c == m && revision.unwrap_or(1) <= 1 {
                push_signal(
                    signals,
                    "ooxml.zero_time_delta",
                    SignalDirection::Automated,
                    18,
                    "Zero Elapsed Authoring Time (created == modified)",
                    format!(
                        "dcterms:created == dcterms:modified ('{c}') with revision={}",
                        revision.unwrap_or(1)
                    ),
                );
            } else if c != m && revision.unwrap_or(0) >= 3 {
                push_signal(
                    signals,
                    "ooxml.multi_revision_timeline",
                    SignalDirection::Organic,
                    -16,
                    "Multi-Revision Creation/Modification Timeline",
                    format!(
                        "created='{c}', modified='{m}', revision={}",
                        revision.unwrap_or(0)
                    ),
                );
            }
        }
    }

    if let Some(ref app) = app_xml {
        if let Some(app_name) = extract_xml_tag_value(app, "Application") {
            let lower = app_name.to_ascii_lowercase();
            let scripted_apps = [
                "python-docx",
                "openpyxl",
                "python-pptx",
                "pandoc",
                "apache poi",
                "docx4j",
                "aspose",
                "reportlab",
                "phpoffice",
                "xlsxwriter",
                "js-xlsx",
            ];
            if scripted_apps.iter().any(|p| lower.contains(p)) {
                push_signal(
                    signals,
                    "ooxml.scripted_generator_app",
                    SignalDirection::Automated,
                    30,
                    "Programmatic Document Library Signature",
                    format!("docProps/app.xml Application='{app_name}'"),
                );
            }
        }
        if let Some(total_time) = extract_xml_tag_value(app, "TotalTime")
            .and_then(|v| v.parse::<u32>().ok())
        {
            if total_time == 0 {
                push_signal(
                    signals,
                    "ooxml.zero_total_edit_time",
                    SignalDirection::Automated,
                    14,
                    "Zero Recorded Editing Minutes (TotalTime=0)",
                    "docProps/app.xml reports TotalTime=0 minutes".to_string(),
                );
            } else if total_time >= 5 {
                push_signal(
                    signals,
                    "ooxml.interactive_edit_duration",
                    SignalDirection::Organic,
                    -16,
                    "Sustained Interactive Edit Time Recorded",
                    format!("docProps/app.xml reports TotalTime={total_time} minutes"),
                );
            }
        }
    }

    // 4. Word w:rsid* session entropy
    if let Some(ref doc) = doc_xml {
        let mut rsids: BTreeSet<String> = BTreeSet::new();
        let bytes = doc.as_bytes();
        let mut i = 0usize;
        while i + 10 < bytes.len() {
            if &bytes[i..i + 6] == b"w:rsid" {
                if let Some(eq) = bytes[i..bytes.len().min(i + 24)].iter().position(|&b| b == b'=') {
                    let q_start = i + eq + 1;
                    if q_start + 10 <= bytes.len()
                        && (bytes[q_start] == b'"' || bytes[q_start] == b'\'')
                    {
                        let quote = bytes[q_start];
                        let val_start = q_start + 1;
                        if let Some(q_end) = bytes[val_start..bytes.len().min(val_start + 16)]
                            .iter()
                            .position(|&b| b == quote)
                        {
                            let val = String::from_utf8_lossy(&bytes[val_start..val_start + q_end])
                                .to_string();
                            if !val.is_empty() {
                                rsids.insert(val);
                            }
                        }
                    }
                }
                i += 6;
            } else {
                i += 1;
            }
        }
        let para_count = doc.matches("<w:p").count();
        if rsids.is_empty() && para_count >= 1 {
            push_signal(
                signals,
                "ooxml.zero_rsid_entropy",
                SignalDirection::Automated,
                16,
                "Zero Word Edit-Session IDs (w:rsid*)",
                format!(
                    "0 w:rsid* session IDs across {para_count} paragraph(s) (Word GUI injects distinct 32-bit hex session IDs per edit)"
                ),
            );
        } else if rsids.len() == 1 && para_count >= 4 {
            push_signal(
                signals,
                "ooxml.uniform_rsid",
                SignalDirection::Automated,
                12,
                "Single Uniform Edit-Session ID Across Document",
                format!(
                    "Exactly 1 distinct w:rsid value across {para_count} paragraphs (single-shot export or script)"
                ),
            );
        } else if rsids.len() >= 4 {
            push_signal(
                signals,
                "ooxml.multi_session_rsid",
                SignalDirection::Organic,
                -20,
                "High Word Edit-Session Entropy (Multiple w:rsid*)",
                format!(
                    "{} distinct w:rsid* session IDs interleaved across {para_count} paragraphs",
                    rsids.len()
                ),
            );
        }
    }
}

// ---------------------------------------------------------------------------
// PDF Structural & XRef Kinematics
// ---------------------------------------------------------------------------

fn extract_pdf_paren_value(data: &[u8], key: &[u8]) -> Option<String> {
    let pos = data.windows(key.len()).position(|w| w == key)?;
    let mut i = pos + key.len();
    while i < data.len() && data[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= data.len() || data[i] != b'(' {
        return None;
    }
    i += 1;
    let start = i;
    while i < data.len() && i < start + 160 {
        if data[i] == b')' && (i == start || data[i - 1] != b'\\') {
            return Some(String::from_utf8_lossy(&data[start..i]).to_string());
        }
        i += 1;
    }
    None
}

fn analyze_pdf_kinematics(data: &[u8], findings: &[Finding], signals: &mut Vec<ProvenanceSignal>) {
    // 1. Check incremental revision count from findings vs single-revision clean xref
    let multi_rev = findings
        .iter()
        .any(|f| f.title.contains("Incremental Revision"));

    // Parse object declaration order and classic xref free-list entries
    let mut obj_nums: Vec<u32> = Vec::new();
    let mut i = 0usize;
    while i + 7 < data.len() && obj_nums.len() < 4096 {
        if &data[i..i + 6] == b" 0 obj" {
            let mut back = i;
            while back > 0 && data[back - 1].is_ascii_digit() {
                back -= 1;
            }
            if back < i
                && (back == 0 || matches!(data[back - 1], b'\n' | b'\r' | b' '))
                && let Ok(s) = std::str::from_utf8(&data[back..i])
                && let Ok(num) = s.parse::<u32>()
            {
                obj_nums.push(num);
            }
            i += 6;
        } else {
            i += 1;
        }
    }

    let mut non_zero_free_slots = 0usize;
    if let Some(xref_pos) = data.windows(5).position(|w| w == b"xref\n" || w == b"xref\r") {
        let tail = &data[xref_pos..data.len().min(xref_pos + 65_536)];
        let text = String::from_utf8_lossy(tail);
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed == "trailer" {
                break;
            }
            if trimmed.len() >= 18
                && trimmed.ends_with(" f")
                && !trimmed.starts_with("0000000000 65535")
            {
                non_zero_free_slots += 1;
            }
        }
    }

    let strictly_sequential = obj_nums.len() >= 4
        && obj_nums
            .iter()
            .enumerate()
            .all(|(idx, &num)| num == (idx as u32 + 1));

    if !multi_rev && strictly_sequential && non_zero_free_slots == 0 {
        push_signal(
            signals,
            "pdf.monotonic_xref_zero_free",
            SignalDirection::Automated,
            22,
            "Strictly Sequential Objects & Zero Free XRef Slots",
            format!(
                "{} objects numbered 1..{} in single revision (%%EOF=1) with 0 freed xref slots",
                obj_nums.len(),
                obj_nums.len()
            ),
        );
    } else if multi_rev || non_zero_free_slots >= 2 {
        push_signal(
            signals,
            "pdf.fragmented_interactive_history",
            SignalDirection::Organic,
            -20,
            "Fragmented / Incremental Edit History",
            format!(
                "multi_revision={multi_rev}, freed_xref_slots={non_zero_free_slots}, object_count={}",
                obj_nums.len()
            ),
        );
    }

    // 2. CreationDate vs ModDate delta
    let cdate = extract_pdf_paren_value(data, b"/CreationDate");
    let mdate = extract_pdf_paren_value(data, b"/ModDate");
    match (cdate.as_deref(), mdate.as_deref()) {
        (Some(c), Some(m)) if c == m => {
            push_signal(
                signals,
                "pdf.zero_time_delta",
                SignalDirection::Automated,
                14,
                "CreationDate Equals ModDate (0s Delta)",
                format!("/CreationDate == /ModDate ('{c}')"),
            );
        }
        (Some(c), Some(m)) if c != m => {
            push_signal(
                signals,
                "pdf.distinct_mod_timeline",
                SignalDirection::Organic,
                -14,
                "Distinct PDF Creation & Modification Timestamps",
                format!("/CreationDate='{c}', /ModDate='{m}'"),
            );
        }
        (None, None) => {
            push_signal(
                signals,
                "pdf.no_timestamps",
                SignalDirection::Automated,
                10,
                "No Authoring Timestamps Present",
                "PDF lacks /CreationDate and /ModDate (typical of minimal generators or scrubbed output)"
                    .to_string(),
            );
        }
        _ => {}
    }

    // 3. Scripted /Producer or /Creator detection
    let producer = extract_pdf_paren_value(data, b"/Producer").unwrap_or_default();
    let creator = extract_pdf_paren_value(data, b"/Creator").unwrap_or_default();
    let combined = format!("{producer} {creator}").to_ascii_lowercase();
    let scripted_producers = [
        "reportlab",
        "weasyprint",
        "pymupdf",
        "fpdf",
        "pdfkit",
        "wkhtmltopdf",
        "skia/pdf",
        "headlesschrome",
        "playwright",
        "puppeteer",
        "matplotlib",
        "typst",
        "cairo",
        "pdf-lib",
        "jspdf",
        "latex",
        "pdftex",
    ];
    let interactive_producers = [
        "adobe acrobat",
        "indesign",
        "illustrator",
        "quartz pdfcontext",
        "microsoft word",
        "preview",
    ];
    if let Some(hit) = scripted_producers.iter().find(|p| combined.contains(**p)) {
        push_signal(
            signals,
            "pdf.scripted_producer",
            SignalDirection::Automated,
            28,
            "Programmatic PDF Generator Signature",
            format!("Matched '{hit}' in /Producer='{producer}' /Creator='{creator}'"),
        );
    } else if let Some(hit) = interactive_producers.iter().find(|p| combined.contains(**p)) {
        push_signal(
            signals,
            "pdf.interactive_producer",
            SignalDirection::Organic,
            -14,
            "Interactive Authoring Application Signature",
            format!("Matched '{hit}' in /Producer='{producer}' /Creator='{creator}'"),
        );
    }
}

// ---------------------------------------------------------------------------
// Image (PNG / JPEG / WebP / TIFF) Physics & Quantization Kinematics
// ---------------------------------------------------------------------------

/// Standard ITU-T T.81 JPEG 8x8 zigzag scan order (maps zigzag index -> row-major index).
const JPEG_ZIGZAG_ORDER: [usize; 64] = [
     0,  1,  8, 16,  9,  2,  3, 10,
    17, 24, 32, 25, 18, 11,  4,  5,
    12, 19, 26, 33, 40, 48, 41, 34,
    27, 20, 13,  6,  7, 14, 21, 28,
    35, 42, 49, 56, 57, 50, 43, 36,
    29, 22, 15, 23, 30, 37, 44, 51,
    58, 59, 52, 45, 38, 31, 39, 46,
    53, 60, 61, 54, 47, 55, 62, 63,
];

fn ijg_scaled_table(quality: u8) -> [u8; 64] {
    let q = quality.clamp(1, 100) as u32;
    let scale = if q < 50 { 5000 / q } else { 200 - q * 2 };
    let mut out = [0u8; 64];
    for (zz_idx, &rm_idx) in JPEG_ZIGZAG_ORDER.iter().enumerate() {
        let base = IJG_STD_LUMA_Q50[rm_idx];
        let v = ((base as u32 * scale + 50) / 100).clamp(1, 255);
        out[zz_idx] = v as u8;
    }
    out
}

/// Extract the first 8-bit luminance (table ID 0) DQT matrix from a JPEG bitstream.
fn extract_jpeg_luma_dqt(data: &[u8]) -> Option<[u8; 64]> {
    if data.len() < 4 || data[0] != 0xFF || data[1] != 0xD8 {
        return None;
    }
    let mut pos = 2usize;
    while pos + 4 <= data.len() {
        if data[pos] != 0xFF {
            break;
        }
        while pos < data.len() && data[pos] == 0xFF {
            pos += 1;
        }
        if pos >= data.len() {
            break;
        }
        let marker = data[pos];
        pos += 1;
        if marker == 0xD9 || marker == 0xDA {
            break;
        }
        if (0xD0..=0xD7).contains(&marker) || marker == 0x01 {
            continue;
        }
        if pos + 2 > data.len() {
            break;
        }
        let seg_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
        if seg_len < 2 || pos + seg_len > data.len() {
            break;
        }
        let payload = &data[pos + 2..pos + seg_len];
        if marker == 0xDB {
            let mut p = 0usize;
            while p < payload.len() {
                let pq_tq = payload[p];
                let precision = pq_tq >> 4;
                let table_id = pq_tq & 0x0F;
                p += 1;
                let entry_bytes = if precision == 0 { 64 } else { 128 };
                if p + entry_bytes > payload.len() {
                    break;
                }
                if table_id == 0 && precision == 0 {
                    let mut mat = [0u8; 64];
                    mat.copy_from_slice(&payload[p..p + 64]);
                    return Some(mat);
                }
                p += entry_bytes;
            }
        }
        pos += seg_len;
    }
    None
}

fn best_ijg_match(dqt: &[u8; 64]) -> (u8, u32) {
    let mut best_q = 50u8;
    let mut best_l1 = u32::MAX;
    for q in 50u8..=100 {
        let std_t = ijg_scaled_table(q);
        let l1: u32 = dqt
            .iter()
            .zip(std_t.iter())
            .map(|(&a, &b)| (a as i32 - b as i32).unsigned_abs())
            .sum();
        if l1 < best_l1 {
            best_l1 = l1;
            best_q = q;
        }
    }
    (best_q, best_l1)
}

fn analyze_image_kinematics(
    format: FileFormat,
    data: &[u8],
    report: &FileReport,
    signals: &mut Vec<ProvenanceSignal>,
    confirmed_synthetic: &mut bool,
) {
    // 1. Check findings for explicit AI/synthetic generator metadata vs authentic camera EXIF triad
    let ai_keywords = [
        "stable diffusion",
        "comfyui",
        "midjourney",
        "dall-e",
        "dall·e",
        "novelai",
        "automatic1111",
        "invokeai",
        "firefly",
        "imagen",
        "flux",
        "trainedalgorithmicmedia",
        "digitalSourceType",
    ];
    let scripted_img_tools = [
        "pillow",
        "matplotlib",
        "imagemagick",
        "lavf",
        "cairo",
        "playwright",
        "puppeteer",
        "opencv",
        "scikit-image",
    ];

    let mut ai_hit: Option<String> = None;
    let mut scripted_hit: Option<String> = None;
    let mut has_camera_make = false;
    let mut has_camera_model = false;
    let mut has_capture_or_lens = false;

    for f in &report.findings {
        let title_low = f.title.to_ascii_lowercase();
        let detail_low = f.detail.to_ascii_lowercase();
        if title_low.contains("camera make") {
            has_camera_make = true;
        }
        if title_low.contains("camera model") {
            has_camera_model = true;
        }
        if title_low.contains("lens")
            || title_low.contains("serial")
            || title_low.contains("makernote")
            || title_low.contains("original capture")
            || title_low.contains("gps")
        {
            has_capture_or_lens = true;
        }
        if ai_hit.is_none() {
            if title_low.contains("(parameters)")
                || title_low.contains("(prompt)")
                || title_low.contains("(workflow)")
            {
                ai_hit = Some(f.title.clone());
            } else if let Some(k) = ai_keywords
                .iter()
                .find(|k| detail_low.contains(**k) || title_low.contains(**k))
            {
                ai_hit = Some(format!("'{k}' in {}", f.title));
            }
        }
        if scripted_hit.is_none()
            && let Some(k) = scripted_img_tools.iter().find(|k| detail_low.contains(**k))
        {
            scripted_hit = Some(format!("'{k}' in {}", f.title));
        }
    }

    if let Some(hit) = ai_hit {
        *confirmed_synthetic = true;
        push_signal(
            signals,
            "img.ai_generator_metadata",
            SignalDirection::Automated,
            45,
            "Explicit AI / Diffusion Generator Metadata",
            format!("Detected synthetic pipeline marker: {hit}"),
        );
    } else if let Some(hit) = scripted_hit {
        push_signal(
            signals,
            "img.library_encoder_signature",
            SignalDirection::Automated,
            24,
            "Programmatic Imaging Library Signature",
            format!("Detected scripted imaging library: {hit}"),
        );
    }

    let has_camera_triad = has_camera_make && has_camera_model && has_capture_or_lens;
    if has_camera_triad {
        push_signal(
            signals,
            "img.camera_exif_triad",
            SignalDirection::Organic,
            -28,
            "Coherent Camera Hardware EXIF Triad",
            "Camera Make + Model + hardware/capture metadata present (note: EXIF can be forged; verify alongside pixel/DQT signals)"
                .to_string(),
        );
    } else if report.findings.is_empty() {
        push_signal(
            signals,
            "img.zero_camera_pipeline",
            SignalDirection::Automated,
            18,
            "Zero Camera Pipeline / Container Metadata",
            "No EXIF, ICC profile, or camera capture headers present (matches programmatic export or scrubbed copy)"
                .to_string(),
        );
    }

    // 2. Canonical 64-multiple diffusion/synthetic dimensions
    if let Some(ref bp) = report.bit_plane
        && bp.width >= 512
        && bp.height >= 512
        && bp.width.is_multiple_of(64)
        && bp.height.is_multiple_of(64)
        && !has_camera_triad
    {
        push_signal(
            signals,
            "img.power64_dimensions",
            SignalDirection::Automated,
            18,
            "Canonical 64-Pixel Diffusion / Synthetic Grid",
            format!(
                "Dimensions {}x{} are exact multiples of 64 with no camera EXIF triad",
                bp.width, bp.height
            ),
        );
    }

    // 3. JPEG DQT matrix match against IJG Annex K standard tables (libjpeg / Pillow / image-crate)
    if format == FileFormat::Jpeg
        && let Some(dqt) = extract_jpeg_luma_dqt(data)
    {
        let (q, l1) = best_ijg_match(&dqt);
        if l1 <= 4 {
            push_signal(
                signals,
                "img.ijg_standard_dqt",
                SignalDirection::Automated,
                16,
                "Standard IJG Library JPEG Quantization Table",
                format!(
                    "Luminance DQT matches standard IJG Annex K Q={q} (L1 distance={l1}; typical of libjpeg/Pillow/Rust encoders rather than custom camera DSP matrices)"
                ),
            );
        } else {
            push_signal(
                signals,
                "img.custom_dqt_matrix",
                SignalDirection::Organic,
                -16,
                "Custom Non-IJG JPEG Quantization Matrix",
                format!(
                    "Luminance DQT deviates from standard IJG tables (min L1 distance={l1} vs Q={q}; common in camera ISPs and dedicated editors)"
                ),
            );
        }
    }

    // 4. Pixel-plane optical noise vs. synthetic exact-flat transitions (fast stride sample)
    if let Some(ref bp) = report.bit_plane {
        // Real camera optical sensors have high LSB transition entropy (~0.45-0.55);
        // computer-drawn plots/UI/synthetic flats have abnormally low transition rate (< 0.22).
        if bp.r_lsb_transition_rate < 0.22 {
            push_signal(
                signals,
                "img.low_lsb_optical_noise",
                SignalDirection::Automated,
                16,
                "Synthetic Low-Noise LSB Plane (Non-Optical)",
                format!(
                    "Red-channel LSB spatial transition rate is {:.3} (<0.220; real optical sensors exhibit ~0.45–0.52 spatial LSB entropy)",
                    bp.r_lsb_transition_rate
                ),
            );
        } else if (0.42..=0.56).contains(&bp.r_lsb_transition_rate) && has_camera_triad {
            push_signal(
                signals,
                "img.optical_lsb_noise",
                SignalDirection::Organic,
                -10,
                "Natural Optical Sensor LSB Entropy",
                format!(
                    "Red-channel LSB spatial transition rate is {:.3} (consistent with natural sensor shot noise)",
                    bp.r_lsb_transition_rate
                ),
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Audio (WAV / MP3 / FLAC / MP4-M4A) DSP & Container Kinematics
// ---------------------------------------------------------------------------

fn analyze_audio_kinematics(
    format: FileFormat,
    data: &[u8],
    findings: &[Finding],
    signals: &mut Vec<ProvenanceSignal>,
) {
    // 1. Check for scripted/synthetic audio encoder signatures in existing findings
    let scripted_audio = [
        "lavf",
        "lavc",
        "libsndfile",
        "scipy",
        "pydub",
        "elevenlabs",
        "suno",
        "coqui",
        "bark",
    ];
    for f in findings {
        let low = f.detail.to_ascii_lowercase();
        if let Some(hit) = scripted_audio.iter().find(|k| low.contains(**k)) {
            push_signal(
                signals,
                "aud.scripted_encoder",
                SignalDirection::Automated,
                22,
                "Programmatic / Synthesis Audio Encoder Tag",
                format!("Matched '{hit}' in {} ({})", f.title, f.detail),
            );
            break;
        }
    }

    match format {
        FileFormat::Wav => analyze_wav_dsp_kinematics(data, signals),
        FileFormat::Mp4 => analyze_mp4_kinematics(data, signals),
        _ => {}
    }
}

fn analyze_wav_dsp_kinematics(data: &[u8], signals: &mut Vec<ProvenanceSignal>) {
    if data.len() < 44 || &data[0..4] != b"RIFF" || &data[8..12] != b"WAVE" {
        return;
    }
    let mut pos = 12usize;
    let mut audio_format = 0u16;
    let mut channels = 0u16;
    let mut sample_rate = 0u32;
    let mut bits_per_sample = 0u16;
    let mut pcm_data: Option<&[u8]> = None;

    while pos + 8 <= data.len() {
        let id = &data[pos..pos + 4];
        let len = u32::from_le_bytes([data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]])
            as usize;
        let start = pos + 8;
        let Some(end) = start.checked_add(len) else {
            break;
        };
        if end > data.len() {
            break;
        }
        if id == b"fmt " && len >= 16 {
            audio_format = u16::from_le_bytes([data[start], data[start + 1]]);
            channels = u16::from_le_bytes([data[start + 2], data[start + 3]]);
            sample_rate = u32::from_le_bytes([
                data[start + 4],
                data[start + 5],
                data[start + 6],
                data[start + 7],
            ]);
            bits_per_sample = u16::from_le_bytes([data[start + 14], data[start + 15]]);
        } else if id == b"data" && pcm_data.is_none() {
            pcm_data = Some(&data[start..end]);
        }
        pos = end.saturating_add(len & 1);
    }

    let Some(pcm) = pcm_data else {
        return;
    };
    if audio_format != 1 || channels == 0 || sample_rate == 0 || bits_per_sample != 16 {
        return;
    }

    let frame_bytes = (channels as usize) * 2;
    let total_frames = pcm.len() / frame_bytes;
    if total_frames < 256 {
        return;
    }

    // 1. Exact integer-second / exact 100ms-grid duration check
    let sr = sample_rate as usize;
    if total_frames >= sr / 2 && total_frames.is_multiple_of(sr) {
        push_signal(
            signals,
            "aud.exact_integer_duration",
            SignalDirection::Automated,
            18,
            "Exact Integer-Second Sample Length",
            format!(
                "{total_frames} frames at {sample_rate} Hz = exact {}.000s (live mic recordings almost never terminate on an exact sample multiple of sample_rate)",
                total_frames / sr
            ),
        );
    }

    // 2. Digital-zero (0x0000) silence-run check (real ADCs/mics have >= ±1 LSB thermal noise)
    let mut cur_zero_run = 0usize;
    let mut max_zero_run = 0usize;
    let mut zero_run_frames = 0usize;
    let max_scan_frames = total_frames.min(sr * 10); // bounded O(N) scan up to 10s
    for f in 0..max_scan_frames {
        let base = f * frame_bytes;
        let sample = i16::from_le_bytes([pcm[base], pcm[base + 1]]);
        if sample == 0 {
            cur_zero_run += 1;
        } else {
            if cur_zero_run >= 64 {
                zero_run_frames += cur_zero_run;
                if cur_zero_run > max_zero_run {
                    max_zero_run = cur_zero_run;
                }
            }
            cur_zero_run = 0;
        }
    }
    if cur_zero_run >= 64 {
        zero_run_frames += cur_zero_run;
        if cur_zero_run > max_zero_run {
            max_zero_run = cur_zero_run;
        }
    }

    if max_zero_run >= 64 {
        let pct = (zero_run_frames as f64 / max_scan_frames as f64) * 100.0;
        push_signal(
            signals,
            "aud.digital_zero_silence",
            SignalDirection::Automated,
            24,
            "Bit-Exact Digital-Zero Silence Runs (No Mic Floor)",
            format!(
                "Longest bit-exact 0x0000 run={max_zero_run} samples ({pct:.1}% of scanned audio); real microphone ADC paths retain thermal noise floor"
            ),
        );
    } else if max_scan_frames >= 2048 {
        push_signal(
            signals,
            "aud.live_noise_floor",
            SignalDirection::Organic,
            -16,
            "Continuous Non-Zero Noise Floor",
            format!("0 digital-zero runs >=64 samples across {max_scan_frames} frames"),
        );
    }

    // 3. Spectral brickwall check via Hann-windowed real DFT on 512-sample frame (sr >= 32 kHz)
    if sample_rate >= 32_000 && total_frames >= 512 {
        // Pick the loudest 512-sample window among up to 8 evenly spaced offsets
        let n = 512usize;
        let step = ((total_frames - n) / 8).max(1);
        let mut best_off = 0usize;
        let mut best_energy = 0.0f64;
        for w in 0..8 {
            let off = (w * step).min(total_frames - n);
            let mut e = 0.0f64;
            for k in 0..n {
                let b = (off + k) * frame_bytes;
                let s = i16::from_le_bytes([pcm[b], pcm[b + 1]]) as f64 / 32768.0;
                e += s * s;
            }
            if e > best_energy {
                best_energy = e;
                best_off = off;
            }
        }

        if best_energy > 1e-4 {
            let mut windowed = [0.0f64; 512];
            for (k, slot) in windowed.iter_mut().enumerate() {
                let b = (best_off + k) * frame_bytes;
                let s = i16::from_le_bytes([pcm[b], pcm[b + 1]]) as f64 / 32768.0;
                let hann = 0.5 * (1.0 - (2.0 * PI * k as f64 / (n - 1) as f64).cos());
                *slot = s * hann;
            }

            // Compute DFT power in speech/core band (300 Hz..6 kHz) vs upper band (12 kHz..Nyquist)
            let bin_hz = sample_rate as f64 / n as f64;
            let mut core_power = 0.0f64;
            let mut core_bins = 0usize;
            let mut hi_power = 0.0f64;
            let mut hi_bins = 0usize;

            for k in 1..(n / 2) {
                let freq = k as f64 * bin_hz;
                let in_core = (300.0..=6000.0).contains(&freq);
                let in_hi = freq >= 12_000.0;
                if !in_core && !in_hi {
                    continue;
                }
                let mut re = 0.0f64;
                let mut im = 0.0f64;
                let angle_step = -2.0 * PI * (k as f64) / (n as f64);
                for (t, &x) in windowed.iter().enumerate() {
                    let ang = angle_step * (t as f64);
                    re += x * ang.cos();
                    im += x * ang.sin();
                }
                let mag2 = re * re + im * im;
                if in_core {
                    core_power += mag2;
                    core_bins += 1;
                } else if in_hi {
                    hi_power += mag2;
                    hi_bins += 1;
                }
            }

            if core_bins > 0 && hi_bins > 0 {
                let core_avg = core_power / core_bins as f64;
                let hi_avg = (hi_power / hi_bins as f64).max(1e-12);
                let drop_db = 10.0 * (core_avg / hi_avg).log10();
                if drop_db > 45.0 {
                    push_signal(
                        signals,
                        "aud.spectral_brickwall",
                        SignalDirection::Automated,
                        20,
                        "Sharp High-Frequency Spectral Cutoff (>12 kHz)",
                        format!(
                            "Upper-band energy (>=12 kHz) drops {drop_db:.1} dB below core band in {sample_rate} Hz container (typical of neural vocoders or band-limited synthesis)"
                        ),
                    );
                }
            }
        }
    }
}

fn analyze_mp4_kinematics(data: &[u8], signals: &mut Vec<ProvenanceSignal>) {
    // Check mvhd creation_time / modification_time == 0 (epoch-zero ffmpeg/scripted/scrubbed)
    if let Some(pos) = data.windows(4).position(|w| w == b"mvhd")
        && pos + 24 <= data.len()
    {
        let version = data[pos + 4];
        let (ctime, mtime) = if version == 0 {
            let c = u32::from_be_bytes([data[pos + 8], data[pos + 9], data[pos + 10], data[pos + 11]])
                as u64;
            let m = u32::from_be_bytes([
                data[pos + 12],
                data[pos + 13],
                data[pos + 14],
                data[pos + 15],
            ]) as u64;
            (c, m)
        } else if version == 1 && pos + 32 <= data.len() {
            let c = u64::from_be_bytes([
                data[pos + 8],
                data[pos + 9],
                data[pos + 10],
                data[pos + 11],
                data[pos + 12],
                data[pos + 13],
                data[pos + 14],
                data[pos + 15],
            ]);
            let m = u64::from_be_bytes([
                data[pos + 16],
                data[pos + 17],
                data[pos + 18],
                data[pos + 19],
                data[pos + 20],
                data[pos + 21],
                data[pos + 22],
                data[pos + 23],
            ]);
            (c, m)
        } else {
            return;
        };

        if ctime == 0 && mtime == 0 {
            push_signal(
                signals,
                "aud.mp4_epoch_zero",
                SignalDirection::Automated,
                16,
                "MP4 Movie Header Timestamps Zeroed",
                "mvhd creation_time == 0 and modification_time == 0 (programmatic muxer or scrubbed container)"
                    .to_string(),
            );
        } else if ctime > 0 && mtime > ctime {
            push_signal(
                signals,
                "aud.mp4_distinct_timestamps",
                SignalDirection::Organic,
                -12,
                "Non-Zero Distinct MP4 Capture/Edit Timestamps",
                format!("mvhd creation_time={ctime}, modification_time={mtime}"),
            );
        }
    }
}

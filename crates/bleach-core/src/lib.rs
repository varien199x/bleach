pub mod audio_forensics;
pub mod demo;
pub mod image_forensics;
pub mod ooxml_forensics;
pub mod pdf_forensics;
pub mod provenance;
pub mod receipt;
pub mod text;

pub use provenance::{ProvenanceAnalysis, ProvenanceClass, ProvenanceSignal, SignalDirection};

pub use receipt::{
    BATCH_RECEIPT_SCHEMA_V2, BatchReceiptBundle, RECEIPT_SCHEMA_V2, ReceiptPayload,
    ReceiptSignature, ReceiptVerification, ScrubReceipt, SkippedEntry, build_commit_str,
    compute_batch_manifest_sha256, parse_ed25519_secret_key, sign_receipt, verify_receipt_json,
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Read;
use thiserror::Error;

#[cfg(not(fuzzing))]
pub const MAX_FILE_BYTES: usize = 100 * 1024 * 1024; // 100 MiB hard cap
#[cfg(fuzzing)]
pub const MAX_FILE_BYTES: usize = 512 * 1024; // 512 KiB fuzzing cap

pub const MAX_TEXT_BYTES: usize = 16 * 1024 * 1024; // 16 MiB hard cap
pub const MAX_IMAGE_PIXELS: u64 = 48_000_000; // 48 MP decompression-bomb cap

#[cfg(not(fuzzing))]
pub const MAX_DECOMPRESSED_BYTES: usize = 8 * 1024 * 1024; // 8 MiB global cumulative inflate budget
#[cfg(fuzzing)]
pub const MAX_DECOMPRESSED_BYTES: usize = 64 * 1024; // 64 KiB fuzzing inflate budget

#[cfg(not(fuzzing))]
pub const MAX_OOXML_ENTRY_INFLATED_BYTES: usize = 16 * 1024 * 1024; // 16 MiB per-entry cap (further bounded by global budget)
#[cfg(fuzzing)]
pub const MAX_OOXML_ENTRY_INFLATED_BYTES: usize = 64 * 1024;

pub const MAX_FINDINGS: usize = 2_000;

/// Global cumulative decompression budget shared across all streams/chunks in a single file
/// so N stacked compressed chunks cannot multiply past `MAX_DECOMPRESSED_BYTES`.
pub struct DecompressBudget {
    remaining: usize,
}

impl Default for DecompressBudget {
    fn default() -> Self {
        Self {
            remaining: MAX_DECOMPRESSED_BYTES,
        }
    }
}

impl DecompressBudget {
    pub fn new(limit: usize) -> Self {
        Self { remaining: limit }
    }

    pub fn remaining(&self) -> usize {
        self.remaining
    }

    /// Incrementally read from a compressed decoder up to `min(stream_cap, self.remaining)` (soft cap).
    pub fn read_bounded<R: Read>(&mut self, reader: R, stream_cap: usize) -> Vec<u8> {
        let cap = stream_cap.min(self.remaining);
        if cap == 0 {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut limited = reader.take(cap as u64);
        let _ = limited.read_to_end(&mut out);
        self.remaining = self.remaining.saturating_sub(out.len());
        out
    }

    /// Strictly read from a compressed decoder, failing closed with `BleachError::DecompressionLimit`
    /// if the stream expands past `min(entry_cap, self.remaining)` — never silent truncation, never panic.
    pub fn read_strict<R: Read>(
        &mut self,
        reader: R,
        entry_cap: usize,
        context: &str,
    ) -> Result<Vec<u8>, BleachError> {
        let cap = entry_cap.min(self.remaining);
        let mut out = Vec::new();
        let mut limited = reader.take((cap as u64).saturating_add(1));
        limited
            .read_to_end(&mut out)
            .map_err(|e| BleachError::MalformedContainer(format!("inflate error on {context}: {e}")))?;
        if out.len() > cap {
            self.remaining = 0;
            return Err(BleachError::DecompressionLimit {
                limit: cap,
                context: context.to_string(),
            });
        }
        self.remaining = self.remaining.saturating_sub(out.len());
        Ok(out)
    }

    /// Charge stored (uncompressed) entry bytes against the same per-entry and cumulative budgets.
    pub fn consume_stored(
        &mut self,
        bytes: &[u8],
        entry_cap: usize,
        context: &str,
    ) -> Result<Vec<u8>, BleachError> {
        let cap = entry_cap.min(self.remaining);
        if bytes.len() > cap {
            self.remaining = 0;
            return Err(BleachError::DecompressionLimit {
                limit: cap,
                context: context.to_string(),
            });
        }
        self.remaining = self.remaining.saturating_sub(bytes.len());
        Ok(bytes.to_vec())
    }
}

#[derive(Debug, Error)]
pub enum BleachError {
    #[error("input is empty")]
    EmptyInput,
    #[error("input exceeds safety limit of {limit} bytes (got {actual})")]
    InputTooLarge { actual: usize, limit: usize },
    #[error("decompression limit of {limit} bytes exceeded ({context})")]
    DecompressionLimit { limit: usize, context: String },
    #[error("ZIP entry count {actual} exceeds safety limit of {limit}")]
    ZipEntryLimit { actual: usize, limit: usize },
    #[error("unsupported or unrecognized file format")]
    UnsupportedFormat,
    #[error("unsupported format ({0}) — nothing was sanitized or exported")]
    UnsupportedFormatDetail(String),
    #[error("malformed container structure: {0}")]
    MalformedContainer(String),
    #[error("image dimensions {width}x{height} exceed safety budget")]
    ImageTooLarge { width: u32, height: u32 },
    #[error("decode failed: {0}")]
    DecodeError(String),
    #[error("encode failed: {0}")]
    EncodeError(String),
    #[error("cryptographic RNG unavailable: {0}")]
    RngUnavailable(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    Warning,
    Info,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FileFormat {
    Png,
    Jpeg,
    Webp,
    Tiff,
    Pdf,
    Docx,
    Xlsx,
    Pptx,
    Wav,
    Mp3,
    Flac,
    Mp4,
    Unknown,
}

impl FileFormat {
    pub fn mime(self) -> &'static str {
        match self {
            FileFormat::Png => "image/png",
            FileFormat::Jpeg => "image/jpeg",
            FileFormat::Webp => "image/webp",
            FileFormat::Tiff => "image/tiff",
            FileFormat::Pdf => "application/pdf",
            FileFormat::Docx => {
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
            }
            FileFormat::Xlsx => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            FileFormat::Pptx => {
                "application/vnd.openxmlformats-officedocument.presentationml.presentation"
            }
            FileFormat::Wav => "audio/wav",
            FileFormat::Mp3 => "audio/mpeg",
            FileFormat::Flac => "audio/flac",
            FileFormat::Mp4 => "audio/mp4",
            FileFormat::Unknown => "application/octet-stream",
        }
    }

    pub fn extension(self) -> &'static str {
        match self {
            FileFormat::Png => "png",
            FileFormat::Jpeg => "jpg",
            FileFormat::Webp => "webp",
            FileFormat::Tiff => "tif",
            FileFormat::Pdf => "pdf",
            FileFormat::Docx => "docx",
            FileFormat::Xlsx => "xlsx",
            FileFormat::Pptx => "pptx",
            FileFormat::Wav => "wav",
            FileFormat::Mp3 => "mp3",
            FileFormat::Flac => "flac",
            FileFormat::Mp4 => "m4a",
            FileFormat::Unknown => "bin",
        }
    }

    pub fn category(self) -> &'static str {
        match self {
            FileFormat::Png | FileFormat::Jpeg | FileFormat::Webp | FileFormat::Tiff => "image",
            FileFormat::Pdf => "pdf",
            FileFormat::Docx | FileFormat::Xlsx | FileFormat::Pptx => "office",
            FileFormat::Wav | FileFormat::Mp3 | FileFormat::Flac | FileFormat::Mp4 => "audio",
            FileFormat::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub category: String,
    pub title: String,
    pub detail: String,
    pub severity: Severity,
    pub offset: usize,
    pub length: usize,
    pub hex_excerpt: String,
    pub removable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecodedPayload {
    pub scheme: String,
    pub decoded_text: String,
    pub hex_bytes: String,
    pub byte_len: usize,
    pub offset: usize,
    pub confidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntropyProfile {
    pub overall_shannon: f64,
    pub max_block_shannon: f64,
    pub min_block_shannon: f64,
    pub block_bins: Vec<f64>,
    pub anomaly_note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BitPlaneStats {
    pub width: u32,
    pub height: u32,
    pub r_lsb_ones_ratio: f64,
    pub g_lsb_ones_ratio: f64,
    pub b_lsb_ones_ratio: f64,
    pub r_lsb_transition_rate: f64,
    pub chi_square_uniformity: f64,
    pub suspicious_lsb: bool,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileReport {
    pub format: FileFormat,
    pub category: String,
    pub mime: String,
    pub byte_size: usize,
    pub sha256_hex: String,
    pub critical_count: usize,
    pub warning_count: usize,
    pub info_count: usize,
    pub findings: Vec<Finding>,
    pub decoded_payloads: Vec<DecodedPayload>,
    pub entropy: EntropyProfile,
    pub bit_plane: Option<BitPlaneStats>,
    pub provenance: Option<ProvenanceAnalysis>,
    pub summary_tags: Vec<String>,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct ScrubOptions {
    /// For images: apply subtle calibrated CSPRNG perturbation to disrupt PRNU sensor & perceptual-hash tracking.
    #[serde(default)]
    pub prnu_perturbation: bool,
    /// For images: output JPEG instead of PNG (defaults to original format or PNG for lossless/WebP/TIFF).
    #[serde(default)]
    pub prefer_jpeg: bool,
    /// For images: force deterministic JPEG quality 92 instead of CSPRNG-jittered quality (85–97).
    #[serde(default)]
    pub uniform_encoder: bool,
    /// For PDFs: nuclear flatten (synthesizes minimal single-revision PDF stripping all fonts/scripts/history).
    #[serde(default)]
    pub pdf_nuclear_flatten: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScrubResult {
    pub output_format: FileFormat,
    pub output_mime: String,
    pub output_extension: String,
    pub original_bytes: usize,
    pub sterile_bytes: usize,
    pub bytes_removed: i64,
    pub original_sha256: String,
    pub sterile_sha256: String,
    pub detected_findings: usize,
    pub removed_findings: usize,
    pub surviving_findings: usize,
    pub total_post_scrub_findings: usize,
    pub verified_clean: bool,
    pub before_entropy: EntropyProfile,
    pub verification_report: FileReport,
    pub receipt: ScrubReceipt,
    pub notes: Vec<String>,
}

/// Fail-closed CSPRNG fill (never falls back to predictable entropy).
pub fn fill_csprng(buf: &mut [u8]) -> Result<(), BleachError> {
    getrandom::fill(buf).map_err(|e| BleachError::RngUnavailable(e.to_string()))
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// Sniff binary format strictly from magic bytes (never trusting caller-supplied extension or MIME).
pub fn detect_format(data: &[u8]) -> FileFormat {
    if data.len() >= 8 && &data[0..8] == b"\x89PNG\r\n\x1a\n" {
        return FileFormat::Png;
    }
    if data.len() >= 3 && data[0] == 0xFF && data[1] == 0xD8 && data[2] == 0xFF {
        return FileFormat::Jpeg;
    }
    if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        return FileFormat::Webp;
    }
    if data.len() >= 4
        && (&data[0..4] == b"II\x2A\x00" || &data[0..4] == b"MM\x00\x2A")
    {
        return FileFormat::Tiff;
    }
    if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WAVE" {
        return FileFormat::Wav;
    }
    if data.len() >= 4 && &data[0..4] == b"fLaC" {
        return FileFormat::Flac;
    }
    if data.len() >= 5 && &data[0..5] == b"%PDF-" {
        return FileFormat::Pdf;
    }
    if data.len() >= 5 {
        let search_end = data.len().min(1024);
        if data[..search_end].windows(5).any(|w| w == b"%PDF-") {
            return FileFormat::Pdf;
        }
    }
    if data.len() >= 4
        && &data[0..4] == b"PK\x03\x04"
        && let Some(ooxml_fmt) = ooxml_forensics::detect_ooxml_format(data)
    {
        return ooxml_fmt;
    }
    if data.len() >= 12 && &data[4..8] == b"ftyp" {
        // Distinguish HEIC/HEIF/AVIF (unsupported image containers) from MP4/M4A audio
        let brand = &data[8..12];
        if !matches!(
            brand,
            b"heic" | b"heix" | b"hevc" | b"mif1" | b"msf1" | b"avif" | b"avis"
        ) {
            return FileFormat::Mp4;
        }
    }
    if data.len() >= 3 && &data[0..3] == b"ID3" {
        return FileFormat::Mp3;
    }
    if data.len() >= 2 && data[0] == 0xFF && (data[1] & 0xE0) == 0xE0 {
        return FileFormat::Mp3;
    }
    FileFormat::Unknown
}

/// Explicitly identify common unsupported formats so BLEACH refuses loudly instead of silently passing.
pub fn identify_unsupported_hint(data: &[u8]) -> Option<&'static str> {
    if data.len() >= 12 && &data[4..8] == b"ftyp" {
        let brand = &data[8..12];
        if matches!(brand, b"heic" | b"heix" | b"hevc" | b"mif1" | b"msf1") {
            return Some("HEIC/HEIF image — convert to PNG/JPEG or screenshot before sharing");
        }
        if matches!(brand, b"avif" | b"avis") {
            return Some("AVIF image — convert to PNG/JPEG before scrubbing");
        }
    }
    if data.len() >= 6 && (&data[0..6] == b"GIF87a" || &data[0..6] == b"GIF89a") {
        return Some("GIF image — unsupported container");
    }
    if data.len() >= 4 && &data[0..4] == b"OggS" {
        return Some("OGG/Opus container — unsupported container");
    }
    if data.len() >= 4 && &data[0..4] == b"\x1A\x45\xDF\xA3" {
        return Some("WebM/Matroska video/audio — unsupported container");
    }
    if data.len() >= 4 && &data[0..4] == b"PK\x03\x04" {
        return Some("generic ZIP archive (non-OOXML) — unpack and scrub inner files individually");
    }
    if data.len() >= 8 && &data[0..8] == b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1" {
        return Some("legacy binary Office (.doc/.xls/.ppt) — resave as .docx/.xlsx/.pptx or PDF first");
    }
    None
}

pub fn hex_excerpt(data: &[u8], offset: usize, max_bytes: usize) -> String {
    if offset >= data.len() || max_bytes == 0 {
        return String::new();
    }
    let end = offset.saturating_add(max_bytes).min(data.len());
    let slice = &data[offset..end];
    let mut out = String::with_capacity(slice.len() * 3 + 4);
    for (i, b) in slice.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{:02x}", b);
    }
    if end < data.len() && max_bytes < 64 {
        out.push_str(" ...");
    }
    out
}

pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut h = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            h -= p * p.log2();
        }
    }
    (h * 1000.0).round() / 1000.0
}

pub fn compute_entropy_profile(data: &[u8]) -> EntropyProfile {
    let overall = shannon_entropy(data);
    if data.is_empty() {
        return EntropyProfile {
            overall_shannon: 0.0,
            max_block_shannon: 0.0,
            min_block_shannon: 0.0,
            block_bins: Vec::new(),
            anomaly_note: None,
        };
    }

    let num_bins = 48usize.min(data.len());
    let mut bins = Vec::with_capacity(num_bins);
    let mut max_h = 0.0f64;
    let mut min_h = 8.0f64;

    for i in 0..num_bins {
        let start = i * data.len() / num_bins;
        let end = ((i + 1) * data.len() / num_bins)
            .max(start + 1)
            .min(data.len());
        let h = shannon_entropy(&data[start..end]);
        if h > max_h {
            max_h = h;
        }
        if h < min_h {
            min_h = h;
        }
        bins.push(h);
    }

    let anomaly_note = if overall > 7.95 && data.len() > 2048 {
        Some(
            "Near-maximal Shannon entropy (>7.95 b/B): compressed stream or potential encrypted/embedded payload."
                .to_string(),
        )
    } else if (max_h - min_h) > 3.5 && num_bins >= 8 {
        Some(
            "Sharp regional entropy contrast between structured metadata headers and compressed/media payload."
                .to_string(),
        )
    } else {
        None
    };

    EntropyProfile {
        overall_shannon: overall,
        max_block_shannon: max_h,
        min_block_shannon: min_h,
        block_bins: bins,
        anomaly_note,
    }
}

fn is_os_reserved_stem(stem: &str) -> bool {
    let up = stem.to_ascii_uppercase();
    matches!(
        up.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Sanitize untrusted filenames for sterile download/CLI export.
/// Strips path separators, control chars, BiDi overrides/isolates, zero-width spoofing chars,
/// and neutralizes OS-reserved Windows device names (CON/NUL/PRN/AUX/COM1-9/LPT1-9).
pub fn sanitize_filename(raw: &str, target_ext: &str) -> String {
    let base_name = raw.rsplit(['/', '\\']).next().unwrap_or("sterile");

    let stem = match base_name.rfind('.') {
        Some(idx) if idx > 0 => &base_name[..idx],
        _ => base_name,
    };

    let mut clean = String::with_capacity(stem.len().min(64) + 16);
    for ch in stem.chars() {
        if is_control_or_bidi_or_zw(ch) {
            continue;
        }
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            clean.push(ch);
        } else if (ch == ' ' || ch == '.') && !clean.ends_with('_') && !clean.is_empty() {
            clean.push('_');
        }
        if clean.len() >= 48 {
            break;
        }
    }

    let clean = clean.trim_matches(['_', '-']);
    let final_stem = if clean.is_empty() || is_os_reserved_stem(clean) {
        "file"
    } else {
        clean
    };
    let clean_ext: String = target_ext
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(8)
        .collect();
    if clean_ext.is_empty() {
        format!("{final_stem}-bleach")
    } else {
        format!("{final_stem}-bleach.{clean_ext}")
    }
}

pub fn is_control_or_bidi_or_zw(ch: char) -> bool {
    let cp = ch as u32;
    ch.is_control()
        || cp == 0x061C
        || (0x200B..=0x200F).contains(&cp)
        || (0x202A..=0x202E).contains(&cp)
        || (0x2060..=0x2069).contains(&cp)
        || cp == 0xFEFF
        || (0xE0000..=0xE007F).contains(&cp)
}

/// Strip dangerous control/BiDi/zero-width chars from untrusted metadata display strings.
pub fn sanitize_display_string(raw: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut count = 0usize;
    for ch in raw.chars() {
        if count >= max_chars {
            out.push_str("...");
            break;
        }
        if ch == '\n' || ch == '\r' || ch == '\t' {
            out.push(' ');
            count += 1;
        } else if is_control_or_bidi_or_zw(ch) {
            continue;
        } else {
            out.push(ch);
            count += 1;
        }
    }
    out.trim().to_string()
}

pub fn inspect_file(data: &[u8]) -> Result<FileReport, BleachError> {
    if data.is_empty() {
        return Err(BleachError::EmptyInput);
    }
    if data.len() > MAX_FILE_BYTES {
        return Err(BleachError::InputTooLarge {
            actual: data.len(),
            limit: MAX_FILE_BYTES,
        });
    }

    let format = detect_format(data);
    let report = match format {
        FileFormat::Png | FileFormat::Jpeg | FileFormat::Webp | FileFormat::Tiff => {
            image_forensics::inspect_image(data, format)?
        }
        FileFormat::Pdf => pdf_forensics::inspect_pdf(data)?,
        FileFormat::Docx | FileFormat::Xlsx | FileFormat::Pptx => {
            ooxml_forensics::inspect_ooxml(data, format)?
        }
        FileFormat::Wav | FileFormat::Mp3 | FileFormat::Flac | FileFormat::Mp4 => {
            audio_forensics::inspect_audio(data, format)?
        }
        FileFormat::Unknown => {
            if let Some(hint) = identify_unsupported_hint(data) {
                return Err(BleachError::UnsupportedFormatDetail(hint.to_string()));
            }
            return Err(BleachError::UnsupportedFormat);
        }
    };
    Ok(report)
}

pub fn scrub_file(
    data: &[u8],
    options: ScrubOptions,
) -> Result<(Vec<u8>, ScrubResult), BleachError> {
    scrub_file_with_key(data, options, None, None)
}

pub fn scrub_file_with_key(
    data: &[u8],
    options: ScrubOptions,
    receipt_secret_key: Option<[u8; 32]>,
    output_filename: Option<String>,
) -> Result<(Vec<u8>, ScrubResult), BleachError> {
    scrub_with_image_filter(data, options, receipt_secret_key, output_filename, None)
}

/// Runs after orientation and perturbation. The returned note is signed.
pub type ImageFilter = fn(&mut image::RgbaImage) -> Result<String, BleachError>;

pub fn scrub_with_image_filter(
    data: &[u8],
    options: ScrubOptions,
    receipt_secret_key: Option<[u8; 32]>,
    output_filename: Option<String>,
    filter: Option<ImageFilter>,
) -> Result<(Vec<u8>, ScrubResult), BleachError> {
    if data.is_empty() {
        return Err(BleachError::EmptyInput);
    }
    if data.len() > MAX_FILE_BYTES {
        return Err(BleachError::InputTooLarge {
            actual: data.len(),
            limit: MAX_FILE_BYTES,
        });
    }

    let before = inspect_file(data)?;
    let (sterile_bytes, out_format, notes) = match before.format {
        FileFormat::Png | FileFormat::Jpeg | FileFormat::Webp | FileFormat::Tiff => {
            image_forensics::scrub_filtered(data, before.format, options, filter)?
        }
        _ if filter.is_some() => return Err(BleachError::UnsupportedFormatDetail(
            "image filter requires PNG, JPEG, WebP or TIFF".into(),
        )),
        FileFormat::Pdf => pdf_forensics::scrub_pdf(data, options)?,
        FileFormat::Docx | FileFormat::Xlsx | FileFormat::Pptx => {
            ooxml_forensics::scrub_ooxml(data, before.format)?
        }
        FileFormat::Wav | FileFormat::Mp3 | FileFormat::Flac | FileFormat::Mp4 => {
            audio_forensics::scrub_audio(data, before.format)?
        }
        FileFormat::Unknown => return Err(BleachError::UnsupportedFormat),
    };

    let after = inspect_file(&sterile_bytes)?;
    let detected_findings = before.findings.len();
    let before_removable = before.findings.iter().filter(|f| f.removable).count();
    let after_removable = after.findings.iter().filter(|f| f.removable).count();
    let total_post_scrub_findings = after.findings.len();
    let removed_findings = before_removable.saturating_sub(after_removable);
    let verified_clean = after_removable == 0 && total_post_scrub_findings == 0;

    let payload = ReceiptPayload {
        schema: RECEIPT_SCHEMA_V2.to_string(),
        tool: "BLEACH".to_string(),
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        build_commit: build_commit_str(),
        input_format: before.format,
        output_format: out_format,
        input_bytes: data.len(),
        output_bytes: sterile_bytes.len(),
        input_sha256: before.sha256_hex.clone(),
        output_sha256: after.sha256_hex.clone(),
        detected_findings,
        removed_findings,
        surviving_findings: after_removable,
        total_post_scrub_findings,
        verified_clean,
        options,
        output_filename,
        notes: notes.clone(),
    };
    let receipt = sign_receipt(payload, receipt_secret_key)?;

    let result = ScrubResult {
        output_format: out_format,
        output_mime: out_format.mime().to_string(),
        output_extension: out_format.extension().to_string(),
        original_bytes: data.len(),
        sterile_bytes: sterile_bytes.len(),
        bytes_removed: data.len() as i64 - sterile_bytes.len() as i64,
        original_sha256: before.sha256_hex,
        sterile_sha256: after.sha256_hex.clone(),
        detected_findings,
        removed_findings,
        surviving_findings: after_removable,
        total_post_scrub_findings,
        verified_clean,
        before_entropy: before.entropy,
        verification_report: after,
        receipt,
        notes,
    };

    Ok((sterile_bytes, result))
}

pub(crate) fn finalize_report(
    format: FileFormat,
    data: &[u8],
    mut findings: Vec<Finding>,
    decoded_payloads: Vec<DecodedPayload>,
    bit_plane: Option<BitPlaneStats>,
    summary_tags: Vec<String>,
) -> FileReport {
    if findings.len() > MAX_FINDINGS {
        findings.truncate(MAX_FINDINGS);
    }
    let critical_count = findings
        .iter()
        .filter(|f| f.severity == Severity::Critical)
        .count();
    let warning_count = findings
        .iter()
        .filter(|f| f.severity == Severity::Warning)
        .count();
    let info_count = findings
        .iter()
        .filter(|f| f.severity == Severity::Info)
        .count();

    let mut report = FileReport {
        format,
        category: format.category().to_string(),
        mime: format.mime().to_string(),
        byte_size: data.len(),
        sha256_hex: sha256_hex(data),
        critical_count,
        warning_count,
        info_count,
        findings,
        decoded_payloads,
        entropy: compute_entropy_profile(data),
        bit_plane,
        provenance: None,
        summary_tags,
    };
    report.provenance = Some(provenance::analyze_provenance(format, data, &report));
    report
}

use bleach_core::demo::{
    generate_demo_audio, generate_demo_docx, generate_demo_image, generate_demo_pdf,
    generate_demo_text,
};
use bleach_core::text::inspect_and_scrub_text;
use bleach_core::{ScrubOptions, inspect_file, sanitize_filename, scrub_file, verify_receipt_json};
use serde::Serialize;
use wasm_bindgen::prelude::*;

#[derive(Serialize)]
struct EngineInfo {
    name: &'static str,
    version: &'static str,
    formats: &'static [&'static str],
    egress_policy: &'static str,
}

#[wasm_bindgen]
pub struct WasmScrubOutput {
    report_json: String,
    sterile_bytes: Vec<u8>,
}

#[wasm_bindgen]
impl WasmScrubOutput {
    pub fn report_json(&self) -> String {
        self.report_json.clone()
    }

    pub fn take_bytes(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.sterile_bytes)
    }
}

#[wasm_bindgen]
pub fn engine_info_json() -> String {
    serde_json::to_string(&EngineInfo {
        name: "BLEACH",
        version: env!("CARGO_PKG_VERSION"),
        formats: &[
            "TEXT", "PNG", "JPEG", "WEBP", "TIFF", "PDF", "DOCX", "XLSX", "PPTX", "WAV", "MP3",
            "FLAC", "MP4",
        ],
        egress_policy: "connect-src 'none'; worker-src 'self' (0 network egress)",
    })
    .unwrap_or_else(|_| "{}".to_string())
}

#[wasm_bindgen]
pub fn inspect_text_json(input: &str) -> Result<String, JsValue> {
    let report = inspect_and_scrub_text(input).map_err(|e| JsValue::from_str(&e.to_string()))?;
    serde_json::to_string(&report).map_err(|e| JsValue::from_str(&e.to_string()))
}

#[wasm_bindgen]
pub fn inspect_file_json(bytes: &[u8]) -> Result<String, JsValue> {
    let report = inspect_file(bytes).map_err(|e| JsValue::from_str(&e.to_string()))?;
    serde_json::to_string(&report).map_err(|e| JsValue::from_str(&e.to_string()))
}

#[wasm_bindgen]
pub fn scrub_file_wasm(bytes: &[u8], options_json: &str) -> Result<WasmScrubOutput, JsValue> {
    let options: ScrubOptions = if options_json.trim().is_empty() {
        ScrubOptions::default()
    } else {
        serde_json::from_str(options_json).map_err(|e| JsValue::from_str(&e.to_string()))?
    };

    let (sterile_bytes, result) =
        scrub_file(bytes, options).map_err(|e| JsValue::from_str(&e.to_string()))?;
    let report_json =
        serde_json::to_string(&result).map_err(|e| JsValue::from_str(&e.to_string()))?;

    Ok(WasmScrubOutput {
        report_json,
        sterile_bytes,
    })
}

#[wasm_bindgen]
pub fn sanitize_filename_wasm(raw: &str, ext: &str) -> String {
    sanitize_filename(raw, ext)
}

#[wasm_bindgen]
pub fn demo_text() -> String {
    generate_demo_text()
}

#[wasm_bindgen]
pub fn demo_image_bytes() -> Vec<u8> {
    generate_demo_image()
}

#[wasm_bindgen]
pub fn demo_pdf_bytes() -> Vec<u8> {
    generate_demo_pdf()
}

#[wasm_bindgen]
pub fn demo_audio_bytes() -> Vec<u8> {
    generate_demo_audio()
}

#[wasm_bindgen]
pub fn verify_receipt_json_wasm(receipt_json: &str, expected_pubkey_b64: Option<String>) -> String {
    let result = verify_receipt_json(receipt_json, expected_pubkey_b64.as_deref());
    serde_json::to_string(&result).unwrap_or_else(|_| "{\"valid\":false}".to_string())
}

#[wasm_bindgen]
pub fn demo_docx_bytes() -> Vec<u8> {
    generate_demo_docx()
}

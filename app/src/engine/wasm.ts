import {
  demo_audio_bytes,
  demo_docx_bytes,
  demo_image_bytes,
  demo_pdf_bytes,
  demo_text,
  engine_info_json,
  initSync,
  inspect_file_json,
  inspect_text_json,
  sanitize_filename_wasm,
  scrub_file_wasm,
  verify_receipt_json_wasm,
} from '../wasm/bleach_wasm.js';
import { BLEACH_WASM_BASE64 } from '../wasm/wasm_bytes';

export type Severity = 'critical' | 'warning' | 'info';

export type FileFormat =
  | 'png'
  | 'jpeg'
  | 'webp'
  | 'tiff'
  | 'pdf'
  | 'docx'
  | 'xlsx'
  | 'pptx'
  | 'wav'
  | 'mp3'
  | 'flac'
  | 'mp4'
  | 'unknown';

export type TextTrapKind =
  | 'zero_width'
  | 'variation_selector'
  | 'unicode_tag'
  | 'bidi_override'
  | 'exotic_whitespace'
  | 'homoglyph'
  | 'control_char';

export interface Finding {
  id: string;
  category: string;
  title: string;
  detail: string;
  severity: Severity;
  offset: number;
  length: number;
  hex_excerpt: string;
  removable: boolean;
}

export interface DecodedPayload {
  scheme: string;
  decoded_text: string;
  hex_bytes: string;
  byte_len: number;
  offset: number;
  confidence: string;
}

export interface EntropyProfile {
  overall_shannon: number;
  max_block_shannon: number;
  min_block_shannon: number;
  block_bins: number[];
  anomaly_note: string | null;
}

export interface BitPlaneStats {
  width: number;
  height: number;
  r_lsb_ones_ratio: number;
  g_lsb_ones_ratio: number;
  b_lsb_ones_ratio: number;
  r_lsb_transition_rate: number;
  chi_square_uniformity: number;
  suspicious_lsb: boolean;
  note: string;
}

export type ProvenanceClass =
  | 'organic_interactive'
  | 'mixed_or_inconclusive'
  | 'programmatic_or_scrubbed'
  | 'synthetic_confirmed';

export type SignalDirection = 'automated' | 'organic' | 'neutral';

export interface ProvenanceSignal {
  id: string;
  direction: SignalDirection;
  weight: number;
  title: string;
  evidence: string;
}

export interface ProvenanceAnalysis {
  classification: ProvenanceClass;
  automation_score: number;
  summary: string;
  signals: ProvenanceSignal[];
}

export interface FileReport {
  format: FileFormat;
  category: string;
  mime: string;
  byte_size: number;
  sha256_hex: string;
  critical_count: number;
  warning_count: number;
  info_count: number;
  findings: Finding[];
  decoded_payloads: DecodedPayload[];
  entropy: EntropyProfile;
  bit_plane: BitPlaneStats | null;
  provenance: ProvenanceAnalysis | null;
  summary_tags: string[];
}

export interface ScrubOptions {
  prnu_perturbation: boolean;
  prefer_jpeg: boolean;
  uniform_encoder?: boolean;
  pdf_nuclear_flatten: boolean;
}

export interface ReceiptSignature {
  alg: string;
  key_id: string;
  public_key_b64: string;
  key_mode: string;
  sig: string;
}

export interface ScrubReceipt {
  schema: string;
  tool: string;
  tool_version: string;
  build_commit: string;
  input_format: FileFormat;
  output_format: FileFormat;
  input_bytes: number;
  output_bytes: number;
  input_sha256: string;
  output_sha256: string;
  detected_findings: number;
  removed_findings: number;
  surviving_findings: number;
  total_post_scrub_findings: number;
  verified_clean: boolean;
  options: ScrubOptions;
  output_filename?: string;
  notes: string[];
  signature: ReceiptSignature;
}

export interface ReceiptVerification {
  valid: boolean;
  key_id: string;
  key_mode: string;
  schema: string;
  canonical_sha256: string;
  reason: string;
}

export interface ScrubResult {
  output_format: FileFormat;
  output_mime: string;
  output_extension: string;
  original_bytes: number;
  sterile_bytes: number;
  bytes_removed: number;
  original_sha256: string;
  sterile_sha256: string;
  detected_findings: number;
  removed_findings: number;
  surviving_findings: number;
  total_post_scrub_findings: number;
  verified_clean: boolean;
  before_entropy: EntropyProfile;
  verification_report: FileReport;
  receipt: ScrubReceipt;
  notes: string[];
}

export interface TextFinding {
  id: string;
  kind: TextTrapKind;
  severity: Severity;
  codepoint: string;
  name: string;
  byte_offset: number;
  char_index: number;
  utf8_hex: string;
  replacement: string | null;
  detail: string;
}

export interface TextToken {
  text: string;
  kind: TextTrapKind | null;
  severity: Severity | null;
  label: string | null;
  codepoint: string | null;
  replacement: string | null;
}

export interface TextScrubStats {
  original_chars: number;
  sterile_chars: number;
  original_bytes: number;
  sterile_bytes: number;
  invisible_removed: number;
  variation_selectors_removed: number;
  unicode_tags_removed: number;
  bidi_removed: number;
  exotic_whitespace_normalized: number;
  homoglyphs_normalized: number;
  control_removed: number;
  total_artifacts: number;
  original_sha256: string;
  sterile_sha256: string;
}

export interface TextReport {
  findings: TextFinding[];
  decoded_payloads: DecodedPayload[];
  tokens: TextToken[];
  sterile_text: string;
  stats: TextScrubStats;
  entropy: EntropyProfile;
  critical_count: number;
  warning_count: number;
  info_count: number;
}

export interface EngineInfo {
  name: string;
  version: string;
  formats: string[];
  egress_policy: string;
}

let initialized = false;

function base64ToUint8Array(b64: string): Uint8Array {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
}

/**
 * Initialize WebAssembly directly from inlined module bytes with zero network requests.
 * Works cleanly under strict CSP `connect-src 'none'`.
 */
export function ensureWasmReady(): void {
  if (!initialized) {
    const wasmBytes = base64ToUint8Array(BLEACH_WASM_BASE64);
    initSync({ module: wasmBytes });
    initialized = true;
  }
}

export function getEngineInfo(): EngineInfo {
  ensureWasmReady();
  return JSON.parse(engine_info_json()) as EngineInfo;
}

export function inspectTextWasm(input: string): TextReport {
  ensureWasmReady();
  return JSON.parse(inspect_text_json(input)) as TextReport;
}

export function inspectFileWasm(bytes: Uint8Array): FileReport {
  ensureWasmReady();
  return JSON.parse(inspect_file_json(bytes)) as FileReport;
}

export function scrubFileWasm(
  bytes: Uint8Array,
  options: ScrubOptions,
): { sterileBytes: Uint8Array; result: ScrubResult } {
  ensureWasmReady();
  const handle = scrub_file_wasm(bytes, JSON.stringify(options));
  try {
    const result = JSON.parse(handle.report_json()) as ScrubResult;
    const sterileBytes = handle.take_bytes();
    return { sterileBytes, result };
  } finally {
    handle.free();
  }
}

export function sanitizeFilenameWasm(raw: string, ext: string): string {
  ensureWasmReady();
  return sanitize_filename_wasm(raw, ext);
}

export function verifyReceiptJsonWasm(
  receiptJson: string,
  expectedPubkeyB64?: string,
): ReceiptVerification {
  ensureWasmReady();
  return JSON.parse(verify_receipt_json_wasm(receiptJson, expectedPubkeyB64)) as ReceiptVerification;
}

export function generateDemoTextWasm(): string {
  ensureWasmReady();
  return demo_text();
}

export function generateDemoImageWasm(): Uint8Array {
  ensureWasmReady();
  return demo_image_bytes();
}

export function generateDemoPdfWasm(): Uint8Array {
  ensureWasmReady();
  return demo_pdf_bytes();
}

export function generateDemoDocxWasm(): Uint8Array {
  ensureWasmReady();
  return demo_docx_bytes();
}

export function generateDemoAudioWasm(): Uint8Array {
  ensureWasmReady();
  return demo_audio_bytes();
}

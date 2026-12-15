import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  generateDemoAudioWasm,
  generateDemoDocxWasm,
  generateDemoImageWasm,
  generateDemoPdfWasm,
  generateDemoTextWasm,
  getEngineInfo,
  inspectFileWasm,
  inspectTextWasm,
  sanitizeFilenameWasm,
  scrubFileWasm,
  verifyReceiptJsonWasm,
} from './wasm';

const EXPECTED_CSP =
  "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; style-src 'self'; img-src 'self' blob:; media-src 'self' blob:; font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none';";

describe('BLEACH WebAssembly forensic engine', () => {
  it('initializes with zero network fetch and reports zero-egress policy', () => {
    const info = getEngineInfo();
    expect(info.name).toBe('BLEACH');
    expect(info.egress_policy).toContain("connect-src 'none'");
  });

  it('detects, decodes, and sterilizes booby-trapped demo text with 0 survivors', () => {
    const sample = generateDemoTextWasm();
    const report = inspectTextWasm(sample);
    expect(report.stats.total_artifacts).toBeGreaterThan(20);
    expect(report.decoded_payloads.some((p) => p.decoded_text.includes('LEAK-ID:ENG-4092'))).toBe(
      true,
    );
    expect(report.decoded_payloads.some((p) => p.decoded_text.includes('CANARY#77'))).toBe(true);

    const verify = inspectTextWasm(report.sterile_text);
    expect(verify.stats.total_artifacts).toBe(0);
    expect(verify.findings).toHaveLength(0);
    expect(verify.decoded_payloads).toHaveLength(0);
  });

  it('detects GPS, camera serial, XMP, C2PA, and trailing payload in demo photo and scrubs to 0 survivors', () => {
    const img = generateDemoImageWasm();
    const rep = inspectFileWasm(img);
    expect(rep.format).toBe('jpeg');
    expect(rep.findings.some((f) => f.title.includes('GPS'))).toBe(true);
    expect(rep.findings.some((f) => f.title.includes('Body Serial'))).toBe(true);
    expect(rep.findings.some((f) => f.title.includes('C2PA'))).toBe(true);
    expect(rep.bit_plane).not.toBeNull();
    expect(rep.provenance).not.toBeNull();
    expect(rep.provenance?.signals.length).toBeGreaterThan(0);

    const { result } = scrubFileWasm(img, {
      prnu_perturbation: true,
      prefer_jpeg: false,
      pdf_nuclear_flatten: false,
    });
    expect(result.surviving_findings).toBe(0);
    expect(result.removed_findings).toBeGreaterThanOrEqual(8);
    expect(result.verification_report.provenance?.classification).toBe('programmatic_or_scrubbed');
  });

  it('detects PDF incremental revisions, JS, URI beacon, and scrubs clean in both modes', () => {
    const pdf = generateDemoPdfWasm();
    const rep = inspectFileWasm(pdf);
    expect(rep.format).toBe('pdf');
    expect(rep.findings.some((f) => f.title.includes('Incremental Revision'))).toBe(true);
    expect(rep.findings.some((f) => f.title.includes('JavaScript'))).toBe(true);

    for (const nuclear of [false, true]) {
      const { result } = scrubFileWasm(pdf, {
        prnu_perturbation: false,
        prefer_jpeg: false,
        pdf_nuclear_flatten: nuclear,
      });
      expect(result.surviving_findings).toBe(0);
    }
  });

  it('detects WAV RIFF INFO, bext, and trailing payload and scrubs to 0 survivors', () => {
    const wav = generateDemoAudioWasm();
    const rep = inspectFileWasm(wav);
    expect(rep.format).toBe('wav');
    expect(rep.findings.length).toBeGreaterThanOrEqual(4);

    const { result } = scrubFileWasm(wav, {
      prnu_perturbation: false,
      prefer_jpeg: false,
      pdf_nuclear_flatten: false,
    });
    expect(result.surviving_findings).toBe(0);
  });

  it('detects DOCX author/company/tracked deletions and scrubs with verified receipt', () => {
    const docx = generateDemoDocxWasm();
    const rep = inspectFileWasm(docx);
    expect(rep.format).toBe('docx');
    expect(rep.decoded_payloads.some((p) => p.decoded_text.includes('AGENT-44'))).toBe(true);

    const { result } = scrubFileWasm(docx, {
      prnu_perturbation: false,
      prefer_jpeg: false,
      pdf_nuclear_flatten: false,
    });
    expect(result.verified_clean).toBe(true);
    expect(result.total_post_scrub_findings).toBe(0);
    expect(result.receipt.schema).toBe('bleach.receipt.v2');
    expect(result.receipt.signature.alg).toBe('Ed25519');
    expect(result.receipt.signature.key_mode).toBe('ephemeral');

    // Verify signed receipt roundtrip + 1-byte tamper detection in WASM
    const receiptJson = JSON.stringify(result.receipt);
    const verified = verifyReceiptJsonWasm(receiptJson);
    expect(verified.valid).toBe(true);
    expect(verified.key_id).toBe(result.receipt.signature.key_id);

    const tampered = {
      ...result.receipt,
      output_sha256: `${result.receipt.output_sha256.startsWith('0') ? '1' : '0'}${result.receipt.output_sha256.slice(1)}`,
    };
    const rejected = verifyReceiptJsonWasm(JSON.stringify(tampered));
    expect(rejected.valid).toBe(false);
    expect(rejected.reason).toContain('Ed25519 signature mismatch');
  });

  it('supports deterministic JPEG quality (92) via uniform_encoder option', () => {
    const img = generateDemoImageWasm();
    const { result } = scrubFileWasm(img, {
      prnu_perturbation: false,
      prefer_jpeg: true,
      uniform_encoder: true,
      pdf_nuclear_flatten: false,
    });
    expect(result.verified_clean).toBe(true);
    expect(result.notes.some((n) => n.includes('deterministic quality (92)'))).toBe(true);
  });

  it('check-wasm-bindgen.mjs parses table/bare Cargo.toml + Cargo.lock and exits 1 with actionable hint on mismatch', () => {
    const dir = mkdtempSync(join(tmpdir(), 'bleach-bindgen-test-'));
    try {
      const tomlPath = join(dir, 'Cargo.toml');
      const lockPath = join(dir, 'Cargo.lock');
      writeFileSync(
        tomlPath,
        '[workspace.dependencies]\nwasm-bindgen = { version = "^0.2.120", features = ["serde-serialize"] }\n',
      );
      writeFileSync(
        lockPath,
        '[[package]]\nname = "wasm-bindgen"\nversion = "0.2.130"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n',
      );
      const script = resolve('..', 'scripts', 'check-wasm-bindgen.mjs');

      // Mismatch -> exit 1 with actionable install command
      const failRun = spawnSync(process.execPath, [script], {
        env: {
          ...process.env,
          BLEACH_CARGO_TOML: tomlPath,
          BLEACH_CARGO_LOCK: lockPath,
          BLEACH_BINDGEN_VERSION: 'wasm-bindgen 0.2.129',
        },
        encoding: 'utf8',
      });
      expect(failRun.status).toBe(1);
      expect(failRun.stderr).toContain('run cargo install wasm-bindgen-cli --version 0.2.130 --locked');

      // Exact Cargo.lock match -> exit 0
      const okRun = spawnSync(process.execPath, [script], {
        env: {
          ...process.env,
          BLEACH_CARGO_TOML: tomlPath,
          BLEACH_CARGO_LOCK: lockPath,
          BLEACH_BINDGEN_VERSION: 'wasm-bindgen 0.2.130',
        },
        encoding: 'utf8',
      });
      expect(okRun.status).toBe(0);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('sanitizes BiDi, path traversal, and OS-reserved filenames safely', () => {
    const clean = sanitizeFilenameWasm('../../\u202Egpj.exe\u200Bfile.jpg', 'jpg');
    expect(clean).not.toContain('..');
    expect(clean).not.toContain('\u202E');
    expect(clean.endsWith('-bleach.jpg')).toBe(true);
    expect(sanitizeFilenameWasm('CON.jpg', 'jpg')).toBe('file-bleach.jpg');
  });

  it('enforces exact CSP string equality, DNS prefetch off, zero inline styles, zero dangerous HTML sinks, and zero storage/network calls', () => {
    const html = readFileSync(resolve('index.html'), 'utf8');
    expect(html).toContain('http-equiv="x-dns-prefetch-control" content="off"');
    const cspMatch = html.match(/http-equiv="Content-Security-Policy"\s+content="([^"]+)"/);
    expect(cspMatch?.[1]).toBe(EXPECTED_CSP);

    const files = [
      resolve('src/App.tsx'),
      resolve('src/components/DevViewPanel.tsx'),
      resolve('src/components/Icons.tsx'),
      resolve('src/engine/wasm.ts'),
      resolve('src/engine/worker.ts'),
      resolve('src/engine/client.ts'),
    ];
    for (const file of files) {
      const src = readFileSync(file, 'utf8');
      expect(src).not.toMatch(/style\s*=\s*\{/);
      expect(src).not.toContain('dangerouslySetInnerHTML');
      expect(src).not.toContain('innerHTML');
      expect(src).not.toContain('localStorage');
      expect(src).not.toContain('sessionStorage');
      expect(src).not.toContain('indexedDB');
      expect(src).not.toMatch(/\bfetch\s*\(/);
      expect(src).not.toContain('XMLHttpRequest');
      expect(src).not.toContain('new Function');
    }
  });
});

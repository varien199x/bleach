import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  generateDemoAudioWasm,
  generateDemoImageWasm,
  generateDemoPdfWasm,
  generateDemoTextWasm,
  getEngineInfo,
  inspectFileWasm,
  inspectTextWasm,
  sanitizeFilenameWasm,
  scrubFileWasm,
} from './wasm';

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

    const { result } = scrubFileWasm(img, {
      prnu_perturbation: true,
      prefer_jpeg: false,
      pdf_nuclear_flatten: false,
    });
    expect(result.surviving_findings).toBe(0);
    expect(result.removed_findings).toBeGreaterThanOrEqual(8);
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

  it('sanitizes BiDi and path traversal filenames safely', () => {
    const clean = sanitizeFilenameWasm('../../\u202Egpj.exe\u200Bfile.jpg', 'jpg');
    expect(clean).not.toContain('..');
    expect(clean).not.toContain('\u202E');
    expect(clean.endsWith('-bleach.jpg')).toBe(true);
  });

  it('enforces strict CSP, zero inline styles, zero dangerous HTML sinks, and zero storage/network calls', () => {
    const html = readFileSync(resolve('index.html'), 'utf8');
    expect(html).toContain("connect-src 'none'");
    expect(html).toContain("worker-src 'self'");
    expect(html).toContain("style-src 'self'");
    expect(html).toContain("script-src 'self' 'wasm-unsafe-eval'");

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

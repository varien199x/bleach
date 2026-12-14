import { useCallback, useEffect, useRef, useState } from 'react';
import { DevViewPanel } from './components/DevViewPanel';
import {
  BleachMark,
  IconAlert,
  IconCheck,
  IconClear,
  IconCode,
  IconCopy,
  IconDownload,
  IconUpload,
} from './components/Icons';
import { bleachClient } from './engine/client';
import type { FileReport, ScrubResult, TextReport, TextToken } from './engine/wasm';

const MAX_PREVIEW_BYTES = 25 * 1024 * 1024;
const MAX_UPLOAD_BYTES = 100 * 1024 * 1024;

type ActiveKind = 'empty' | 'file' | 'text';

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
}

function tokenClass(tok: TextToken): string {
  if (tok.kind === 'homoglyph') return 'uv-tok uv-tok--homoglyph';
  if (tok.severity === 'critical') return 'uv-tok uv-tok--crit';
  return 'uv-tok uv-tok--warn';
}

export function App() {
  const [wasmReady, setWasmReady] = useState(false);
  const [busy, setBusy] = useState(false);
  const [wasmError, setWasmError] = useState<string | null>(null);
  const [activeKind, setActiveKind] = useState<ActiveKind>('empty');
  const [devView, setDevView] = useState(false);
  const [dragActive, setDragActive] = useState(false);

  // File forensic state
  const [fileName, setFileName] = useState<string>('');
  const [fileReport, setFileReport] = useState<FileReport | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [previewUrl, setPreviewUrl] = useState<string | null>(null);
  const [scrubResult, setScrubResult] = useState<ScrubResult | null>(null);

  // Scrub options
  const [prnuPerturbation, setPrnuPerturbation] = useState(false);
  const [uniformEncoder, setUniformEncoder] = useState(false);
  const [pdfNuclearFlatten, setPdfNuclearFlatten] = useState(false);

  // Text forensic state
  const [rawText, setRawText] = useState<string>('');
  const [textReport, setTextReport] = useState<TextReport | null>(null);
  const [copiedNotice, setCopiedNotice] = useState(false);

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const rawFileBytesRef = useRef<Uint8Array | null>(null);
  const sterileFileBytesRef = useRef<Uint8Array | null>(null);
  const activeUrlsRef = useRef<Set<string>>(new Set());
  const scanGenRef = useRef(0);

  const zeroizeBuffers = useCallback(() => {
    if (rawFileBytesRef.current) {
      rawFileBytesRef.current.fill(0);
      rawFileBytesRef.current = null;
    }
    if (sterileFileBytesRef.current) {
      sterileFileBytesRef.current.fill(0);
      sterileFileBytesRef.current = null;
    }
  }, []);

  const revokeAllUrls = useCallback(() => {
    for (const url of activeUrlsRef.current) {
      URL.revokeObjectURL(url);
    }
    activeUrlsRef.current.clear();
  }, []);

  const createTrackedBlobUrl = useCallback((bytes: Uint8Array, mime: string): string => {
    const copy = new Uint8Array(bytes.byteLength);
    copy.set(bytes);
    const url = URL.createObjectURL(new Blob([copy], { type: mime }));
    activeUrlsRef.current.add(url);
    return url;
  }, []);

  const clearAll = useCallback(() => {
    scanGenRef.current += 1;
    revokeAllUrls();
    zeroizeBuffers();
    bleachClient.reset();
    setBusy(false);
    setActiveKind('empty');
    setFileName('');
    setFileReport(null);
    setErrorMsg(null);
    setPreviewUrl(null);
    setScrubResult(null);
    setRawText('');
    setTextReport(null);
    setCopiedNotice(false);
    if (fileInputRef.current) {
      fileInputRef.current.value = '';
    }
  }, [revokeAllUrls, zeroizeBuffers]);

  // Warm isolated WASM Worker on mount (zero network requests)
  useEffect(() => {
    let active = true;
    bleachClient
      .init()
      .then(() => {
        if (active) setWasmReady(true);
      })
      .catch((err: unknown) => {
        if (active) setWasmError(err instanceof Error ? err.message : String(err));
      });
    return () => {
      active = false;
    };
  }, []);

  // Wipe memory, zeroize buffers, terminate worker & revoke blob URLs on unmount/pagehide/bfcache
  useEffect(() => {
    const onPageHide = () => clearAll();
    const onPageShow = (ev: PageTransitionEvent) => {
      if (ev.persisted) clearAll();
    };
    const onBeforeUnload = () => {
      revokeAllUrls();
      zeroizeBuffers();
      bleachClient.reset();
    };
    window.addEventListener('pagehide', onPageHide);
    window.addEventListener('pageshow', onPageShow);
    window.addEventListener('beforeunload', onBeforeUnload);
    return () => {
      window.removeEventListener('pagehide', onPageHide);
      window.removeEventListener('pageshow', onPageShow);
      window.removeEventListener('beforeunload', onBeforeUnload);
      revokeAllUrls();
      zeroizeBuffers();
      bleachClient.reset();
    };
  }, [clearAll, revokeAllUrls, zeroizeBuffers]);

  const inspectRawFile = useCallback(
    async (name: string, bytes: Uint8Array) => {
      const gen = ++scanGenRef.current;
      revokeAllUrls();
      zeroizeBuffers();
      setErrorMsg(null);
      setScrubResult(null);
      setPreviewUrl(null);
      setRawText('');
      setTextReport(null);

      if (bytes.byteLength === 0) {
        setErrorMsg('File is empty.');
        return;
      }
      if (bytes.byteLength > MAX_UPLOAD_BYTES) {
        setErrorMsg(`File exceeds ${formatBytes(MAX_UPLOAD_BYTES)} local safety cap.`);
        return;
      }

      setBusy(true);
      try {
        const report = await bleachClient.inspectFile(bytes);
        if (scanGenRef.current !== gen) {
          bytes.fill(0);
          return;
        }
        rawFileBytesRef.current = bytes;
        setFileName(name);
        setFileReport(report);
        setActiveKind('file');

        // Only create blob previews after Rust magic-byte verification & size check
        if (
          bytes.byteLength <= MAX_PREVIEW_BYTES &&
          (report.category === 'image' || report.category === 'audio')
        ) {
          setPreviewUrl(createTrackedBlobUrl(bytes, report.mime));
        }
      } catch (err) {
        bytes.fill(0);
        if (scanGenRef.current !== gen) return;
        setActiveKind('empty');
        setFileName('');
        setFileReport(null);
        setErrorMsg(err instanceof Error ? err.message : String(err));
      } finally {
        if (scanGenRef.current === gen) setBusy(false);
      }
    },
    [createTrackedBlobUrl, revokeAllUrls, zeroizeBuffers],
  );

  const handleSelectedFile = useCallback(
    async (file: File | null | undefined) => {
      if (!file) return;
      if (file.size > MAX_UPLOAD_BYTES) {
        setErrorMsg(`File exceeds ${formatBytes(MAX_UPLOAD_BYTES)} local safety cap.`);
        return;
      }
      const buf = await file.arrayBuffer();
      await inspectRawFile(file.name, new Uint8Array(buf));
    },
    [inspectRawFile],
  );

  const analyzeTextNow = useCallback(
    async (value: string) => {
      const gen = ++scanGenRef.current;
      revokeAllUrls();
      zeroizeBuffers();
      setFileName('');
      setFileReport(null);
      setPreviewUrl(null);
      setScrubResult(null);
      setRawText(value);
      setErrorMsg(null);
      setCopiedNotice(false);

      if (value.length === 0) {
        setTextReport(null);
        setActiveKind('empty');
        return;
      }
      setBusy(true);
      try {
        const report = await bleachClient.inspectText(value);
        if (scanGenRef.current !== gen) return;
        setTextReport(report);
        setActiveKind('text');
      } catch (err) {
        if (scanGenRef.current !== gen) return;
        setTextReport(null);
        setErrorMsg(err instanceof Error ? err.message : String(err));
      } finally {
        if (scanGenRef.current === gen) setBusy(false);
      }
    },
    [revokeAllUrls, zeroizeBuffers],
  );

  // Global paste handler so pasting text or an image works anywhere without clicking first
  useEffect(() => {
    const onPaste = (ev: ClipboardEvent) => {
      const target = ev.target as HTMLElement | null;
      if (target && (target.tagName === 'TEXTAREA' || target.tagName === 'INPUT')) {
        return;
      }
      const file = ev.clipboardData?.files?.[0];
      if (file) {
        ev.preventDefault();
        void handleSelectedFile(file);
        return;
      }
      const pasted = ev.clipboardData?.getData('text/plain');
      if (pasted && wasmReady) {
        ev.preventDefault();
        void analyzeTextNow(pasted);
      }
    };
    window.addEventListener('paste', onPaste);
    return () => window.removeEventListener('paste', onPaste);
  }, [analyzeTextNow, handleSelectedFile, wasmReady]);

  const triggerDownload = useCallback(
    (bytes: Uint8Array, mime: string, downloadName: string) => {
      const url = createTrackedBlobUrl(bytes, mime);
      const a = document.createElement('a');
      a.href = url;
      a.download = downloadName;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      window.setTimeout(() => {
        if (activeUrlsRef.current.has(url)) {
          URL.revokeObjectURL(url);
          activeUrlsRef.current.delete(url);
        }
      }, 2000);
    },
    [createTrackedBlobUrl],
  );

  const handleScrubFile = useCallback(async () => {
    const rawBytes = rawFileBytesRef.current;
    if (!rawBytes || !fileReport) return;
    const gen = scanGenRef.current;
    setErrorMsg(null);
    setBusy(true);
    try {
      const { sterileBytes, result } = await bleachClient.scrubFile(rawBytes, {
        prnu_perturbation: prnuPerturbation,
        prefer_jpeg: false,
        uniform_encoder: uniformEncoder,
        pdf_nuclear_flatten: pdfNuclearFlatten,
      });
      if (scanGenRef.current !== gen) {
        sterileBytes.fill(0);
        return;
      }
      if (sterileFileBytesRef.current) {
        sterileFileBytesRef.current.fill(0);
      }
      sterileFileBytesRef.current = sterileBytes;
      setScrubResult(result);
      const safeName = await bleachClient.sanitizeFilename(
        fileName || 'file',
        result.output_extension,
      );
      triggerDownload(sterileBytes, result.output_mime, safeName);
    } catch (err) {
      if (scanGenRef.current === gen) {
        setErrorMsg(err instanceof Error ? err.message : String(err));
      }
    } finally {
      if (scanGenRef.current === gen) setBusy(false);
    }
  }, [fileName, fileReport, pdfNuclearFlatten, prnuPerturbation, triggerDownload, uniformEncoder]);

  const handleRedownloadSterile = useCallback(async () => {
    const bytes = sterileFileBytesRef.current;
    if (!bytes || !scrubResult) return;
    const safeName = await bleachClient.sanitizeFilename(
      fileName || 'file',
      scrubResult.output_extension,
    );
    triggerDownload(bytes, scrubResult.output_mime, safeName);
  }, [fileName, scrubResult, triggerDownload]);

  const handleCopySterileText = useCallback(async () => {
    if (!textReport) return;
    try {
      await navigator.clipboard.writeText(textReport.sterile_text);
      setCopiedNotice(true);
      window.setTimeout(() => setCopiedNotice(false), 2000);
    } catch {
      setErrorMsg('Clipboard write blocked; use .txt download instead.');
    }
  }, [textReport]);

  const handleDownloadSterileText = useCallback(async () => {
    if (!textReport) return;
    const bytes = new TextEncoder().encode(textReport.sterile_text);
    const safeName = await bleachClient.sanitizeFilename('clean-text', 'txt');
    triggerDownload(bytes, 'text/plain;charset=utf-8', safeName);
  }, [textReport, triggerDownload]);

  const handleDownloadReceipt = useCallback(async () => {
    if (!scrubResult) return;
    const json = `${JSON.stringify(scrubResult.receipt, null, 2)}\n`;
    const bytes = new TextEncoder().encode(json);
    const safeName = await bleachClient.sanitizeFilename(
      `${fileName || 'file'}-receipt`,
      'json',
    );
    triggerDownload(bytes, 'application/json;charset=utf-8', safeName);
  }, [fileName, scrubResult, triggerDownload]);

  const loadDemoPhoto = useCallback(async () => {
    const bytes = await bleachClient.demoBytes('photo');
    await inspectRawFile('leica-press-proof.jpg', bytes);
  }, [inspectRawFile]);

  const loadDemoText = useCallback(async () => {
    const sample = await bleachClient.demoText();
    await analyzeTextNow(sample);
  }, [analyzeTextNow]);

  const loadDemoPdf = useCallback(async () => {
    const bytes = await bleachClient.demoBytes('pdf');
    await inspectRawFile('legal-brief.pdf', bytes);
  }, [inspectRawFile]);

  const loadDemoDocx = useCallback(async () => {
    const bytes = await bleachClient.demoBytes('docx');
    await inspectRawFile('draft-memo.docx', bytes);
  }, [inspectRawFile]);

  const loadDemoAudio = useCallback(async () => {
    const bytes = await bleachClient.demoBytes('audio');
    await inspectRawFile('field-memo.wav', bytes);
  }, [inspectRawFile]);

  const isEmpty = activeKind === 'empty';

  return (
    <div
      className={dragActive ? 'app drop-active' : 'app'}
      onDragOver={(e) => {
        e.preventDefault();
        if (!dragActive) setDragActive(true);
      }}
      onDragLeave={(e) => {
        if (e.currentTarget === e.target) setDragActive(false);
      }}
      onDrop={(e) => {
        e.preventDefault();
        setDragActive(false);
        const dropped = e.dataTransfer.files?.[0];
        if (dropped) {
          void handleSelectedFile(dropped);
        }
      }}
    >
      <input
        ref={fileInputRef}
        type="file"
        className="sr-only"
        accept="image/png,image/jpeg,image/webp,image/tiff,application/pdf,application/vnd.openxmlformats-officedocument.wordprocessingml.document,application/vnd.openxmlformats-officedocument.spreadsheetml.sheet,application/vnd.openxmlformats-officedocument.presentationml.presentation,audio/wav,audio/mpeg,audio/flac,audio/mp4,.png,.jpg,.jpeg,.webp,.tif,.tiff,.pdf,.docx,.xlsx,.pptx,.wav,.mp3,.flac,.m4a,.mp4"
        onChange={(e) => void handleSelectedFile(e.target.files?.[0])}
      />

      <header className="top">
        <button type="button" className="brand brand-btn" onClick={clearAll}>
          <BleachMark />
          <span className="wordmark">BLEACH</span>
        </button>
        <div className="top-actions">
          <button
            type="button"
            className="btn btn--sm"
            aria-pressed={devView}
            onClick={() => setDevView((v) => !v)}
          >
            <IconCode />
            Dev View
          </button>
          {!isEmpty && (
            <button type="button" className="btn btn--sm btn--quiet" onClick={clearAll}>
              <IconClear />
              New
            </button>
          )}
        </div>
      </header>
      <hr className="rule" />

      <main className={isEmpty && !devView ? 'main main--landing' : 'main'}>
        {(wasmError || errorMsg) && (
          <div className="callout callout--err" role="alert">
            <IconAlert />
            <span>{wasmError ?? errorMsg}</span>
          </div>
        )}

        {/* LANDING: ONE SINGLE UNIFIED DROP OR PASTE BOX */}
        {isEmpty && (
          <section className="stack stack--lg" aria-label="Drop a file or paste text">
            <div className="stack">
              <h1 className="title">Strip hidden trackers.</h1>
              <p className="lead">
                Drop a file or paste text. Runs 100% offline in Rust + WebAssembly.
              </p>
            </div>

            <div className="inbox brackets">
              <div
                role="button"
                tabIndex={0}
                className={dragActive ? 'dropzone dropzone--active' : 'dropzone'}
                onClick={() => fileInputRef.current?.click()}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    fileInputRef.current?.click();
                  }
                }}
              >
                <IconUpload />
                <span className="dropzone-title">
                  {busy ? 'Scanning in isolated WebAssembly worker...' : 'Drop a photo, PDF, Office doc, or audio file'}
                </span>
                <span className="dropzone-sub">
                  or click to browse · PNG · JPEG · WebP · TIFF · PDF · DOCX · XLSX · PPTX · WAV · MP3 · FLAC · M4A
                </span>
              </div>

              <div className="paste-divider">
                <label htmlFor="bleach-quick-paste" className="sr-only">
                  Or paste text to scan for hidden watermarks
                </label>
                <textarea
                  id="bleach-quick-paste"
                  className="paste-input"
                  rows={2}
                  placeholder="Or paste text here to reveal invisible watermarks & homoglyphs..."
                  value={rawText}
                  disabled={!wasmReady || busy}
                  onChange={(e) => void analyzeTextNow(e.target.value)}
                />
              </div>
            </div>

            <div className="sample-row">
              <span className="quiet sm">Try a booby-trapped sample:</span>
              <button type="button" className="link sm" disabled={!wasmReady || busy} onClick={() => void loadDemoPhoto()}>
                Photo
              </button>
              <span className="quiet">·</span>
              <button type="button" className="link sm" disabled={!wasmReady || busy} onClick={() => void loadDemoText()}>
                Text
              </button>
              <span className="quiet">·</span>
              <button type="button" className="link sm" disabled={!wasmReady || busy} onClick={() => void loadDemoPdf()}>
                PDF
              </button>
              <span className="quiet">·</span>
              <button type="button" className="link sm" disabled={!wasmReady || busy} onClick={() => void loadDemoDocx()}>
                DOCX
              </button>
              <span className="quiet">·</span>
              <button type="button" className="link sm" disabled={!wasmReady || busy} onClick={() => void loadDemoAudio()}>
                Audio
              </button>
            </div>
          </section>
        )}

        {/* ACTIVE FILE RESULT: ONE VERDICT + ONE PRIMARY BUTTON */}
        {activeKind === 'file' && fileReport && (
          <section className="stack stack--lg" aria-label="File forensic X-ray report">
            <div className="action-bar brackets">
              <div className="stack">
                <div className="row">
                  <span
                    className={
                      scrubResult
                        ? scrubResult.verified_clean
                          ? 'state state--ok'
                          : 'state state--err'
                        : fileReport.findings.length > 0
                          ? 'state state--err'
                          : 'state state--ok'
                    }
                  >
                    {scrubResult
                      ? scrubResult.verified_clean
                        ? `Clean copy verified — ${scrubResult.removed_findings} removed, 0 surviving`
                        : `Partial scrub — ${scrubResult.total_post_scrub_findings} finding(s) remained`
                      : fileReport.findings.length > 0
                        ? `${fileReport.findings.length} hidden artifact${fileReport.findings.length === 1 ? '' : 's'} found`
                        : 'Clean — 0 hidden artifacts found'}
                  </span>
                </div>
                <p className="data muted">
                  {fileName} · {fileReport.format.toUpperCase()} · {formatBytes(fileReport.byte_size)}
                  {scrubResult ? ` -> ${formatBytes(scrubResult.sterile_bytes)}` : ''}
                </p>
                {scrubResult && scrubResult.verified_clean && (
                  <p className="hint">
                    Container metadata purged. Visible content, robust watermarks, and downstream platforms can still
                    identify files.
                  </p>
                )}
              </div>

              <div className="action-controls">
                {fileReport.category === 'image' && (
                  <>
                    <label className="choice">
                      <input
                        type="checkbox"
                        checked={prnuPerturbation}
                        onChange={(e) => setPrnuPerturbation(e.target.checked)}
                      />
                      <span>Disrupt sensor fingerprint</span>
                    </label>
                    <label className="choice">
                      <input
                        type="checkbox"
                        checked={uniformEncoder}
                        onChange={(e) => setUniformEncoder(e.target.checked)}
                      />
                      <span>Uniform quality (92)</span>
                    </label>
                  </>
                )}
                {fileReport.category === 'pdf' && (
                  <label className="choice">
                    <input
                      type="checkbox"
                      checked={pdfNuclearFlatten}
                      onChange={(e) => setPdfNuclearFlatten(e.target.checked)}
                    />
                    <span>Nuclear flatten</span>
                  </label>
                )}
                {scrubResult ? (
                  <>
                    <button
                      type="button"
                      className="link sm"
                      disabled={busy}
                      onClick={() => void handleDownloadReceipt()}
                    >
                      Receipt (.json)
                    </button>
                    <button
                      type="button"
                      className={scrubResult.verified_clean ? 'btn btn--ok btn--lg' : 'btn btn--lg'}
                      disabled={busy}
                      onClick={() => void handleRedownloadSterile()}
                    >
                      <IconCheck />
                      Download Clean Copy Again
                    </button>
                  </>
                ) : (
                  <button
                    type="button"
                    className="btn btn--primary btn--lg"
                    disabled={busy}
                    onClick={() => void handleScrubFile()}
                  >
                    <IconDownload />
                    {busy ? 'Rebuilding...' : 'Download Clean Copy'}
                  </button>
                )}
              </div>
            </div>

            {fileReport.decoded_payloads.map((p, idx) => (
              <div key={idx} className="payload-card" role="alert">
                <div className="row between">
                  <span className="state state--err">Hidden payload decoded</span>
                  <span className="data quiet">{p.scheme}</span>
                </div>
                <div className="payload-val">{p.decoded_text}</div>
              </div>
            ))}

            <div className={previewUrl ? 'split' : 'stack'}>
              {previewUrl && (
                <div className="preview-box">
                  {fileReport.category === 'image' ? (
                    <img src={previewUrl} alt="Loaded file preview" className="preview-img" />
                  ) : (
                    <audio controls src={previewUrl} className="preview-audio" />
                  )}
                  <span className="data quiet">
                    {fileReport.bit_plane
                      ? `${fileReport.bit_plane.width}×${fileReport.bit_plane.height} px`
                      : fileReport.mime}
                  </span>
                </div>
              )}

              <div className="card">
                {fileReport.findings.length === 0 ? (
                  <div className="callout callout--ok">
                    <IconCheck />
                    <span>No tracking metadata, scripts, C2PA manifests, or trailing payloads detected.</span>
                  </div>
                ) : (
                  <ul className="findings-list">
                    {fileReport.findings.map((f) => (
                      <li
                        key={f.id}
                        className={
                          f.severity === 'critical'
                            ? 'finding-item finding-item--crit'
                            : f.severity === 'warning'
                              ? 'finding-item finding-item--warn'
                              : 'finding-item finding-item--info'
                        }
                      >
                        <span className="finding-title">{f.title}</span>
                        <span className="finding-detail">{f.detail}</span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          </section>
        )}

        {/* ACTIVE TEXT RESULT: ONE VERDICT + UV MAP + CLEAN COPY */}
        {activeKind === 'text' && textReport && (
          <section className="stack stack--lg" aria-label="Text canary X-ray report">
            <div className="action-bar brackets">
              <div className="stack">
                <span className={textReport.stats.total_artifacts > 0 ? 'state state--err' : 'state state--ok'}>
                  {textReport.stats.total_artifacts > 0
                    ? `${textReport.stats.total_artifacts} hidden trap${textReport.stats.total_artifacts === 1 ? '' : 's'} found`
                    : 'Clean — 0 hidden traps found'}
                </span>
                <p className="data muted">
                  {textReport.stats.invisible_removed +
                    textReport.stats.unicode_tags_removed +
                    textReport.stats.variation_selectors_removed +
                    textReport.stats.bidi_removed}{' '}
                  invisible · {textReport.stats.homoglyphs_normalized} homoglyphs ·{' '}
                  {textReport.stats.exotic_whitespace_normalized} exotic spaces · -
                  {textReport.stats.original_bytes - textReport.stats.sterile_bytes} B
                </p>
              </div>

              <div className="action-controls">
                <button
                  type="button"
                  className="btn btn--lg"
                  onClick={() => void handleDownloadSterileText()}
                >
                  <IconDownload />
                  .txt
                </button>
                <button
                  type="button"
                  className="btn btn--primary btn--lg"
                  onClick={() => void handleCopySterileText()}
                >
                  {copiedNotice ? <IconCheck /> : <IconCopy />}
                  {copiedNotice ? 'Copied Clean Text' : 'Copy Clean Text'}
                </button>
              </div>
            </div>

            {textReport.decoded_payloads.map((p, idx) => (
              <div key={idx} className="payload-card" role="alert">
                <div className="row between">
                  <span className="state state--err">Hidden payload decoded</span>
                  <span className="data quiet">{p.scheme}</span>
                </div>
                <div className="payload-val">{p.decoded_text}</div>
              </div>
            ))}

            <div className="split split--equal">
              <div className="card">
                <div className="card-head">
                  <h2 className="h3">UV X-Ray</h2>
                  <span className="data quiet">Hover markers for codepoint</span>
                </div>
                <div className="uv-box" aria-label="Annotated UV text view">
                  {textReport.tokens.map((tok, i) =>
                    tok.kind ? (
                      <span
                        key={i}
                        className={tokenClass(tok)}
                        title={`${tok.label ?? tok.kind} (${tok.codepoint ?? ''})${tok.replacement ? ` -> '${tok.replacement}'` : ' -> stripped'}`}
                      >
                        {tok.text}
                      </span>
                    ) : (
                      <span key={i}>{tok.text}</span>
                    ),
                  )}
                </div>
              </div>

              <div className="card">
                <div className="card-head">
                  <h2 className="h3">Clean Text</h2>
                  <span className="state state--ok">0 traps</span>
                </div>
                <pre className="uv-box">{textReport.sterile_text}</pre>
              </div>
            </div>
          </section>
        )}

        {/* DEV VIEW (HIDDEN BY DEFAULT) */}
        {devView && (
          <DevViewPanel
            mode={activeKind === 'text' ? 'text' : 'file'}
            fileReport={fileReport}
            scrubResult={scrubResult}
            textReport={textReport}
          />
        )}
      </main>

      <footer className="foot">
        <span>0 egress · CSP connect-src &apos;none&apos; · 0 storage</span>
        <span>Drop another file or press Ctrl+V anytime</span>
      </footer>
    </div>
  );
}

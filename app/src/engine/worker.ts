import {
  ensureWasmReady,
  generateDemoAudioWasm,
  generateDemoDocxWasm,
  generateDemoImageWasm,
  generateDemoPdfWasm,
  generateDemoTextWasm,
  inspectFileWasm,
  inspectTextWasm,
  sanitizeFilenameWasm,
  scrubFileWasm,
  type ScrubOptions,
} from './wasm';

type WorkerRequest =
  | { id: number; op: 'init' }
  | { id: number; op: 'inspect_file'; bytes: Uint8Array }
  | { id: number; op: 'scrub_file'; bytes: Uint8Array; options: ScrubOptions }
  | { id: number; op: 'inspect_text'; text: string }
  | { id: number; op: 'sanitize_filename'; raw: string; ext: string }
  | { id: number; op: 'demo'; kind: 'photo' | 'text' | 'pdf' | 'docx' | 'audio' };

self.onmessage = (ev: MessageEvent<WorkerRequest>) => {
  const req = ev.data;
  try {
    ensureWasmReady();
    switch (req.op) {
      case 'init':
        self.postMessage({ id: req.id, ok: true, data: true });
        return;
      case 'inspect_file': {
        const report = inspectFileWasm(req.bytes);
        req.bytes.fill(0);
        self.postMessage({ id: req.id, ok: true, data: report });
        return;
      }
      case 'scrub_file': {
        const { sterileBytes, result } = scrubFileWasm(req.bytes, req.options);
        req.bytes.fill(0);
        self.postMessage(
          { id: req.id, ok: true, data: { sterileBytes, result } },
          { transfer: [sterileBytes.buffer] },
        );
        return;
      }
      case 'inspect_text': {
        const report = inspectTextWasm(req.text);
        self.postMessage({ id: req.id, ok: true, data: report });
        return;
      }
      case 'sanitize_filename': {
        const name = sanitizeFilenameWasm(req.raw, req.ext);
        self.postMessage({ id: req.id, ok: true, data: name });
        return;
      }
      case 'demo': {
        if (req.kind === 'text') {
          self.postMessage({ id: req.id, ok: true, data: generateDemoTextWasm() });
          return;
        }
        const bytes =
          req.kind === 'photo'
            ? generateDemoImageWasm()
            : req.kind === 'pdf'
              ? generateDemoPdfWasm()
              : req.kind === 'docx'
                ? generateDemoDocxWasm()
                : generateDemoAudioWasm();
        self.postMessage({ id: req.id, ok: true, data: bytes }, { transfer: [bytes.buffer] });
        return;
      }
    }
  } catch (err) {
    self.postMessage({
      id: req.id,
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    });
  }
};

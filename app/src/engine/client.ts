import type { FileReport, ScrubOptions, ScrubResult, TextReport } from './wasm';

const WORKER_TIMEOUT_MS = 25_000;

interface PendingJob {
  resolve: (value: unknown) => void;
  reject: (reason: Error) => void;
  timer: number;
}

class BleachWorkerClient {
  private worker: Worker | null = null;
  private seq = 0;
  private pending = new Map<number, PendingJob>();

  private ensureWorker(): Worker {
    if (!this.worker) {
      this.worker = new Worker(new URL('./worker.ts', import.meta.url), { type: 'module' });
      this.worker.onmessage = (ev: MessageEvent<{ id: number; ok: boolean; data?: unknown; error?: string }>) => {
        const msg = ev.data;
        const job = this.pending.get(msg.id);
        if (!job) return;
        this.pending.delete(msg.id);
        window.clearTimeout(job.timer);
        if (msg.ok) {
          job.resolve(msg.data);
        } else {
          job.reject(new Error(msg.error || 'WASM worker error'));
        }
      };
      this.worker.onerror = (ev) => {
        const err = new Error(ev.message || 'WASM worker crashed');
        this.terminateAndRejectAll(err);
      };
    }
    return this.worker;
  }

  private terminateAndRejectAll(err: Error): void {
    if (this.worker) {
      this.worker.terminate();
      this.worker = null;
    }
    for (const [, job] of this.pending) {
      window.clearTimeout(job.timer);
      job.reject(err);
    }
    this.pending.clear();
  }

  /** Hard-terminate worker to immediately reclaim all WASM linear memory on Clear / pagehide. */
  public reset(): void {
    this.terminateAndRejectAll(new Error('Session cleared'));
  }

  private call<T>(payload: Record<string, unknown>, transfer: Transferable[] = []): Promise<T> {
    const worker = this.ensureWorker();
    const id = ++this.seq;
    return new Promise<T>((resolve, reject) => {
      const timer = window.setTimeout(() => {
        this.pending.delete(id);
        this.terminateAndRejectAll(new Error('Forensic scan exceeded 25s safety timeout'));
      }, WORKER_TIMEOUT_MS);
      this.pending.set(id, {
        resolve: resolve as (v: unknown) => void,
        reject,
        timer,
      });
      worker.postMessage({ id, ...payload }, transfer);
    });
  }

  public init(): Promise<boolean> {
    return this.call<boolean>({ op: 'init' });
  }

  public inspectFile(bytes: Uint8Array): Promise<FileReport> {
    const copy = new Uint8Array(bytes.byteLength);
    copy.set(bytes);
    return this.call<FileReport>({ op: 'inspect_file', bytes: copy }, [copy.buffer]);
  }

  public scrubFile(
    bytes: Uint8Array,
    options: ScrubOptions,
  ): Promise<{ sterileBytes: Uint8Array; result: ScrubResult }> {
    const copy = new Uint8Array(bytes.byteLength);
    copy.set(bytes);
    return this.call<{ sterileBytes: Uint8Array; result: ScrubResult }>(
      { op: 'scrub_file', bytes: copy, options },
      [copy.buffer],
    );
  }

  public inspectText(text: string): Promise<TextReport> {
    return this.call<TextReport>({ op: 'inspect_text', text });
  }

  public sanitizeFilename(raw: string, ext: string): Promise<string> {
    return this.call<string>({ op: 'sanitize_filename', raw, ext });
  }

  public demoBytes(kind: 'photo' | 'pdf' | 'docx' | 'audio'): Promise<Uint8Array> {
    return this.call<Uint8Array>({ op: 'demo', kind });
  }

  public demoText(): Promise<string> {
    return this.call<string>({ op: 'demo', kind: 'text' });
  }
}

export const bleachClient = new BleachWorkerClient();

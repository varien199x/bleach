import type {
  BitPlaneStats,
  DecodedPayload,
  EntropyProfile,
  FileReport,
  ProvenanceAnalysis,
  ScrubResult,
  TextReport,
} from '../engine/wasm';

interface DevViewPanelProps {
  mode: 'file' | 'text';
  fileReport: FileReport | null;
  scrubResult: ScrubResult | null;
  textReport: TextReport | null;
}

function formatHexOffset(off: number): string {
  return `0x${off.toString(16).padStart(6, '0')}`;
}

function EntropyChart({ entropy }: { entropy: EntropyProfile }) {
  const bins = entropy.block_bins;
  const width = 480;
  const height = 64;
  const step = bins.length > 0 ? width / bins.length : 10;
  const barW = Math.max(2, step - 2);

  return (
    <div className="stack">
      <div className="row between">
        <span className="label">Shannon Byte Entropy Profile ({bins.length} blocks)</span>
        <span className="data muted">
          overall {entropy.overall_shannon.toFixed(3)} b/B · min {entropy.min_block_shannon.toFixed(2)} · max{' '}
          {entropy.max_block_shannon.toFixed(2)}
        </span>
      </div>
      <svg
        className="entropy-svg"
        viewBox={`0 0 ${width} ${height}`}
        preserveAspectRatio="none"
        role="img"
        aria-label={`Shannon byte entropy profile, overall ${entropy.overall_shannon.toFixed(2)} bits per byte`}
      >
        <line x1="0" y1="16" x2={width} y2="16" className="entropy-gridline" />
        <line x1="0" y1="32" x2={width} y2="32" className="entropy-gridline" />
        <line x1="0" y1="48" x2={width} y2="48" className="entropy-gridline" />
        {bins.map((val, i) => {
          const norm = Math.max(0.04, Math.min(1, val / 8));
          const h = Math.round(norm * (height - 4));
          const y = height - h;
          return (
            <rect
              key={i}
              x={Math.round(i * step)}
              y={y}
              width={Math.round(barW)}
              height={h}
              className={val >= 7.6 ? 'entropy-bar entropy-bar--high' : 'entropy-bar'}
            />
          );
        })}
      </svg>
      {entropy.anomaly_note && <p className="hint data">{entropy.anomaly_note}</p>}
    </div>
  );
}

function ProvenanceBlock({
  provenance,
  afterProvenance,
}: {
  provenance: ProvenanceAnalysis;
  afterProvenance: ProvenanceAnalysis | null;
}) {
  const badgeLabel =
    provenance.classification === 'synthetic_confirmed'
      ? `SYNTHETIC CONFIRMED · ${provenance.automation_score}/100`
      : provenance.classification === 'programmatic_or_scrubbed'
        ? `PROGRAMMATIC / SCRUBBED · ${provenance.automation_score}/100`
        : provenance.classification === 'organic_interactive'
          ? `ORGANIC / INTERACTIVE · ${provenance.automation_score}/100`
          : `MIXED / INCONCLUSIVE · ${provenance.automation_score}/100`;

  const badgeClass =
    provenance.classification === 'synthetic_confirmed'
      ? 'chip chip--err'
      : provenance.classification === 'programmatic_or_scrubbed'
        ? 'chip chip--warn'
        : provenance.classification === 'organic_interactive'
          ? 'chip chip--ok'
          : 'chip chip--info';

  return (
    <div className="stack">
      <div className="row between">
        <span className="label">Authoring Kinematics &amp; Provenance</span>
        <span className={badgeClass}>{badgeLabel}</span>
      </div>
      <p className="hint data">
        {provenance.summary}
        {afterProvenance
          ? ` Post-scrub kinematics: ${afterProvenance.automation_score}/100 (${afterProvenance.classification.replace(/_/g, ' ')}).`
          : ''}
      </p>
      {provenance.signals.length > 0 && (
        <div className="stack">
          {provenance.signals.map((sig) => (
            <details key={sig.id} className="frame">
              <summary>
                <span>{sig.weight >= 0 ? `+${sig.weight}` : `${sig.weight}`}</span>
                <span className="frame-cat">{sig.direction.toUpperCase()}</span>
                <span>{sig.title}</span>
                <span>{sig.id}</span>
              </summary>
              <pre>{sig.evidence}</pre>
            </details>
          ))}
        </div>
      )}
    </div>
  );
}

function BitPlaneBlock({ stats }: { stats: BitPlaneStats }) {
  return (
    <div className="stack">
      <div className="row between">
        <span className="label">LSB Bit-Plane Analysis ({stats.width}×{stats.height} px)</span>
        <span className={stats.suspicious_lsb ? 'chip chip--err' : 'chip chip--ok'}>
          {stats.suspicious_lsb ? 'LSB ANOMALY' : 'LSB NOMINAL'}
        </span>
      </div>
      <div className="dev-grid">
        <div className="metric-box">
          <span className="metric-label">RGB LSB 1-Bit Ratio</span>
          <span className="metric-value">
            R {stats.r_lsb_ones_ratio.toFixed(3)} · G {stats.g_lsb_ones_ratio.toFixed(3)} · B{' '}
            {stats.b_lsb_ones_ratio.toFixed(3)}
          </span>
        </div>
        <div className="metric-box">
          <span className="metric-label">R LSB Transition Rate</span>
          <span className="metric-value">{stats.r_lsb_transition_rate.toFixed(3)}</span>
        </div>
        <div className="metric-box">
          <span className="metric-label">PoV Chi-Square Score</span>
          <span className="metric-value">{stats.chi_square_uniformity.toFixed(3)}</span>
        </div>
      </div>
      <p className="hint data">{stats.note}</p>
    </div>
  );
}

function DecodedPayloadsHex({ payloads }: { payloads: DecodedPayload[] }) {
  if (payloads.length === 0) return null;
  return (
    <div className="stack">
      <span className="label">Decoded Hidden Payloads ({payloads.length})</span>
      {payloads.map((p, idx) => (
        <details key={idx} className="frame" open>
          <summary>
            <span>{formatHexOffset(p.offset)}</span>
            <span className="frame-cat">{p.confidence}</span>
            <span>{p.scheme}</span>
            <span>{p.byte_len}B</span>
          </summary>
          <pre>
            {`UTF-8: ${p.decoded_text}\nHEX:   ${p.hex_bytes}`}
          </pre>
        </details>
      ))}
    </div>
  );
}

export function DevViewPanel({
  mode,
  fileReport,
  scrubResult,
  textReport,
}: DevViewPanelProps) {
  const entropy = mode === 'file' ? fileReport?.entropy : textReport?.entropy;
  const payloads = mode === 'file' ? fileReport?.decoded_payloads ?? [] : textReport?.decoded_payloads ?? [];

  if (!entropy) {
    return (
      <section className="dev-panel" aria-label="Developer forensic inspector">
        <div className="row between">
          <h2 className="h3">Dev View — Forensic Byte Inspector</h2>
          <span className="chip chip--info">CSP connect-src &apos;none&apos;</span>
        </div>
        <p className="sm muted">
          Load a file, paste text, or trigger a booby-trapped sample to inspect raw hex offsets, SHA-256 byte diffs,
          Shannon entropy bins, and RGB bit-plane statistics.
        </p>
      </section>
    );
  }

  return (
    <section className="dev-panel" aria-label="Developer forensic inspector">
      <div className="row between">
        <h2 className="h3">Dev View — Raw Hex, Byte Diffs &amp; Entropy</h2>
        <span className="chip chip--info">WASM LOCAL · 0 EGRESS</span>
      </div>

      {/* Byte & SHA-256 Diff Table */}
      {mode === 'file' && fileReport && (
        <div className="dev-grid">
          <div className="metric-box">
            <span className="metric-label">Input SHA-256</span>
            <span className="data">{fileReport.sha256_hex}</span>
          </div>
          <div className="metric-box">
            <span className="metric-label">Sterile SHA-256</span>
            <span className="data">
              {scrubResult ? scrubResult.sterile_sha256 : 'Not scrubbed yet'}
            </span>
          </div>
          <div className="metric-box">
            <span className="metric-label">Byte Delta</span>
            <span className="metric-value">
              {scrubResult
                ? `${scrubResult.original_bytes.toLocaleString()} -> ${scrubResult.sterile_bytes.toLocaleString()} (${scrubResult.bytes_removed >= 0 ? '-' : '+'}${Math.abs(scrubResult.bytes_removed).toLocaleString()} B)`
                : `${fileReport.byte_size.toLocaleString()} B (${fileReport.mime})`}
            </span>
          </div>
        </div>
      )}

      {mode === 'text' && textReport && (
        <div className="dev-grid">
          <div className="metric-box">
            <span className="metric-label">Original UTF-8 SHA-256</span>
            <span className="data">{textReport.stats.original_sha256}</span>
          </div>
          <div className="metric-box">
            <span className="metric-label">Sterile UTF-8 SHA-256</span>
            <span className="data">{textReport.stats.sterile_sha256}</span>
          </div>
          <div className="metric-box">
            <span className="metric-label">UTF-8 Byte / Char Diff</span>
            <span className="metric-value">
              {textReport.stats.original_bytes}B -&gt; {textReport.stats.sterile_bytes}B (
              {textReport.stats.original_chars} -&gt; {textReport.stats.sterile_chars} chars)
            </span>
          </div>
        </div>
      )}

      <EntropyChart entropy={entropy} />

      {mode === 'file' && scrubResult && (
        <div className="stack">
          <div className="row between">
            <span className="label">Post-Scrub Byte Entropy Delta (Before vs. Clean)</span>
            <span className="data muted">
              {scrubResult.before_entropy.overall_shannon.toFixed(3)} -&gt;{' '}
              {scrubResult.verification_report.entropy.overall_shannon.toFixed(3)} b/B
            </span>
          </div>
          <svg
            className="entropy-svg"
            viewBox="0 0 480 64"
            preserveAspectRatio="none"
            role="img"
            aria-label="Before vs after byte entropy delta"
          >
            <line x1="0" y1="32" x2="480" y2="32" className="entropy-gridline" />
            {scrubResult.verification_report.entropy.block_bins.map((afterVal, i) => {
              const beforeVal = scrubResult.before_entropy.block_bins[i] ?? afterVal;
              const delta = afterVal - beforeVal;
              const barH = Math.max(2, Math.min(28, Math.round(Math.abs(delta) * 7)));
              const y = delta >= 0 ? 32 - barH : 32;
              const step = 480 / Math.max(1, scrubResult.verification_report.entropy.block_bins.length);
              return (
                <rect
                  key={i}
                  x={Math.round(i * step)}
                  y={y}
                  width={Math.max(2, Math.round(step - 2))}
                  height={barH}
                  className={delta >= 0 ? 'entropy-bar' : 'entropy-bar entropy-bar--high'}
                />
              );
            })}
          </svg>
        </div>
      )}

      {mode === 'file' && fileReport?.provenance && (
        <ProvenanceBlock
          provenance={fileReport.provenance}
          afterProvenance={scrubResult?.verification_report.provenance ?? null}
        />
      )}

      {mode === 'file' && fileReport?.bit_plane && <BitPlaneBlock stats={fileReport.bit_plane} />}

      <DecodedPayloadsHex payloads={payloads} />

      {/* Raw Hex Offset Table */}
      {mode === 'file' && fileReport && (
        <div className="stack">
          <span className="label">Container Artifact Offsets ({fileReport.findings.length})</span>
          {fileReport.findings.length === 0 ? (
            <p className="data muted">No non-essential segments or tracking artifacts detected.</p>
          ) : (
            fileReport.findings.map((f) => (
              <details key={f.id} className="frame">
                <summary>
                  <span>{formatHexOffset(f.offset)}</span>
                  <span className="frame-cat">{f.category}</span>
                  <span>{f.title}</span>
                  <span>+{f.length}B</span>
                </summary>
                <pre>
                  {`OFFSET:   ${formatHexOffset(f.offset)} (${f.offset} dec)\nLENGTH:   ${f.length} bytes\nSEVERITY: ${f.severity.toUpperCase()}\nDETAIL:   ${f.detail}\nHEX:      ${f.hex_excerpt || '(empty)'}`}
                </pre>
              </details>
            ))
          )}
        </div>
      )}

      {mode === 'text' && textReport && (
        <div className="stack">
          <span className="label">Unicode Codepoint Offsets ({textReport.findings.length})</span>
          {textReport.findings.length === 0 ? (
            <p className="data muted">No invisible Unicode traps or homoglyphs detected.</p>
          ) : (
            textReport.findings.slice(0, 120).map((f) => (
              <details key={f.id} className="frame">
                <summary>
                  <span>{formatHexOffset(f.byte_offset)}</span>
                  <span className="frame-cat">{f.codepoint}</span>
                  <span>{f.name}</span>
                  <span>UTF8 {f.utf8_hex}</span>
                </summary>
                <pre>
                  {`CHAR IDX:    ${f.char_index}\nBYTE OFFSET: ${formatHexOffset(f.byte_offset)}\nCODEPOINT:   ${f.codepoint}\nUTF-8 HEX:   ${f.utf8_hex}\nACTION:      ${f.replacement ? `Normalize -> '${f.replacement}'` : 'Strip'}\nDETAIL:      ${f.detail}`}
                </pre>
              </details>
            ))
          )}
        </div>
      )}
    </section>
  );
}

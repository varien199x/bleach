# Changelog

All notable changes to BLEACH are documented in this file.

## [Unreleased]

### Security & Parser Hardening
- **OOXML global decompression budget (`ooxml_forensics.rs`)**: Routed all ZIP `DeflateDecoder` / stored entry reads through the shared cumulative `DecompressBudget` (`MAX_DECOMPRESSED_BYTES = 8 MiB`), added per-entry cap (`MAX_OOXML_ENTRY_INFLATED_BYTES = 16 MiB`), entry-count cap (`MAX_ZIP_ENTRIES = 4,096`), `u64 -> usize` checked bounds, and soft per-entry skipping for malformed/data-descriptor edge cases (fail-closed if primary OOXML document part is unreadable).
- **Explicit XML entity policy**: Documented and enforced zero general/external entity expansion (structural single-pass linear byte scanning only) with a 256 KiB cap on extracted text runs; verified against 9-level Billion Laughs and XXE payloads.
- **VBA macro policy**: Explicitly never parses CFB sector/FAT chains in `vbaProject.bin`; detects, performs bounded 4 KiB shallow ASCII heuristic harvest, and strips all `vbaProject.bin` / `word/*.bin` entries.
- **PDF structural EOF edge cases (`pdf_forensics.rs`)**: Added one-hop indirect `/Length N G R` resolution using a cached per-call object map, tightened `stream` candidate validation (`LF`/`CR`/`SP`/`>` prefix + 512-byte `/Length`/`/Filter` lookback) with `debug_assert!(pos > prev_pos)` progress invariant, and explicit malformed-nesting notice while preserving single-revision rebuilds.
- **Coverage-guided fuzzing (`crates/bleach-fuzz/`)**: Added standalone `cargo-fuzz` / `libFuzzer` crate with 4 targets (`fuzz_pdf`, `fuzz_image_exif`, `fuzz_ooxml`, `fuzz_text`), `#[cfg(fuzzing)]` reduced caps (`512 KiB` file / `64 KiB` inflate), committed demo seed corpus, and nightly `.github/workflows/maintenance.yml` with crash-artifact upload.

### Integrity, Receipts & CLI
- **Tamper-evident signed receipts (`bleach.receipt.v2`)**: Upgraded receipts to Ed25519-signed canonical JSON (sorted keys, zero whitespace) embedding `build_commit` (via `build.rs` `VERGEN_GIT_SHA`), `key_id`, `public_key_b64`, and `key_mode` (`configured` via `--receipt-key` or fail-closed CSPRNG `ephemeral`). Added `bleach receipt --verify` CLI subcommand and `verify_receipt_json_wasm` WASM export, plus `bleach.batch-receipt.v2` with `receipts_manifest_sha256`.
- **JPEG encoder spread & uniform override**: Widened CSPRNG JPEG quality jitter to `85–97` (13 buckets) and added `--uniform-encoder` (CLI) / `Uniform quality (92)` checkbox (web) for deterministic quality `92`.
- **CLI batch-mode safety**: Added deterministic sorted traversal, default symlink skipping (`--follow-links` opt-in), default non-recursive mode (`--recursive` opt-in, max depth 4), non-overwriting output collision dedupe (`-1`, `-2`), basename-only `skipped_entries` reporting, and Ctrl-C partial-state documentation in `--help`.

### CI, Supply Chain & E2E
- **Per-push `cargo-deny`**: Added pinned `cargo-deny@0.22.3` (`advisories`, `licenses`, `sources`) to `.github/workflows/ci.yml` and full check (including `bans`) to `.github/workflows/maintenance.yml`.
- **Multi-platform releases (`release.yml` & `RELEASE.md`)**: Upgraded release workflow to build `linux-x86_64` (static musl), `macos-universal2` (`lipo`), `windows-x86_64` (`.zip`), and platform-independent `web-dist.tar.gz`, with `SHA256SUMS.txt`, optional detached `.minisig` signatures (`MINISIGN_SECRET_KEY`), full toolchain/commit attestation body, and `workflow_dispatch` dry-run support.
- **`Cargo.lock`-anchored `wasm-bindgen` checker**: Upgraded `scripts/check-wasm-bindgen.mjs` to parse both bare and table `Cargo.toml` declarations and enforce exact equality against `Cargo.lock`'s resolved `wasm-bindgen` version with actionable remediation output.
- **Screenshot IHDR validation (`scripts/e2e-browser.mjs`)**: Added zero-dependency PNG IHDR dimension and byte-length (`> 20,000 B`) validation so blank or `1x1` screenshots fail CI loudly.

## [1.0.0] - 2026-12-14
- Initial public release of BLEACH: offline zero-network Rust + WebAssembly forensic X-ray and container sanitizer for Text, PNG/JPEG/WebP/TIFF, PDF, OOXML (DOCX/XLSX/PPTX), and WAV/MP3/FLAC/MP4-M4A, with Obsidian Chiral UI, strict CSP (`connect-src 'none'`), isolated Web Worker execution, standalone `bleach` CLI, and adversarial E2E suite.

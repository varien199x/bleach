# Security Policy & Pre-Launch Assurance

## Reporting a Vulnerability

Report security vulnerabilities privately via GitHub Private Vulnerability Reporting:
https://github.com/varien199x/bleach/security/advisories/new

Please do not open public issues for parser crashes, bypasses, or CSP/XSS findings until coordinated remediation is complete.

For maintainer release signing (`minisign`), multi-platform build attestation, and the GitHub branch/tag protection checklist, see [RELEASE.md](RELEASE.md).

---

## Threat Model & Invariants

BLEACH is designed for untrusted, potentially adversarial files and text processed strictly inside local memory:

1. **Zero Network Egress Policy**: `app/index.html` enforces `default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; style-src 'self'; img-src 'self' blob:; media-src 'self' blob:; font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none';` plus `x-dns-prefetch-control: off` and `referrer: no-referrer`. WebAssembly is loaded from an inlined ES module inside an isolated Web Worker via `initSync` with zero `fetch()` or `XMLHttpRequest` calls. Exact CSP string equality is asserted in CI.
2. **Strict CSP (`style-src 'self'`)**: Zero inline `style=` attributes, zero `dangerouslySetInnerHTML`, zero `innerHTML`, zero `eval`, and zero `new Function`.
3. **Fail-Closed Entropy & Anti-Fingerprinting**: PRNU pixel perturbation, ephemeral receipt key generation, and JPEG quantization-quality randomization (`85–97`) call `getrandom::fill` directly and fail closed if OS/WebCrypto CSPRNG is unavailable.
4. **Magic-Byte Sniffing, Loud Refusal & Shared Resource Budgets**: File formats are determined exclusively from magic bytes (`MAX_FILE_BYTES = 100 MiB`, `MAX_TEXT_BYTES = 16 MiB`, `MAX_IMAGE_PIXELS = 48 MP`, shared cumulative `MAX_DECOMPRESSED_BYTES = 8 MiB` across PDF, PNG, and OOXML ZIP entries, `MAX_ZIP_ENTRIES = 4,096`). Unsupported formats (e.g., `HEIC`/`HEIF`, `AVIF`, `GIF`, `OGG`, `WebM`, legacy `.doc`/`.xls`/`.ppt`, generic `.zip`) are explicitly refused—never silently passed through or marked clean.
5. **Reconciled Verification**: The UI and CLI never report `verified_clean` unless post-scrub re-inspection returns `0` surviving removable findings **and** `0` total residual findings. CLI exits `0` on verified clean, `2` if residual findings remain, and `1` on error.
6. **Tamper-Evident Receipts (`bleach.receipt.v2`)**: Every scrub produces an Ed25519 signature over the deterministic canonical JSON payload (`sorted keys, zero whitespace`) including `build_commit`, `input_sha256`, `output_sha256`, options, and reconciliation counts:
   - **Asymmetry between CLI and Web/WASM**: The CLI supports persistent signing keys via `--receipt-key <path>` (`key_mode: "configured"`) for newsroom/organizational identity. The browser/WASM build (and CLI without `--receipt-key`) uses strictly **ephemeral CSPRNG keys** (`key_mode: "ephemeral"`) with `public_key_b64` embedded in the receipt—consistent with BLEACH's zero-persistence invariant. An ephemeral signature proves the receipt has not been altered since signing, **not** the identity of the operator.
7. **Memory Hygiene & Zero Persistence**: `rawFileBytes` and `sterileFileBytes` are explicitly `.fill(0)` zeroed and the WASM Web Worker is hard-terminated on `New`/`Clear`, `pagehide`, `pageshow` (`bfcache`), and `beforeunload`. `blob:` preview URLs are created only after Rust magic-byte verification and size validation (`<= 25 MiB`) and revoked immediately on cleanup. Zero `localStorage`, `sessionStorage`, cookies, or `IndexedDB`.
8. **Filename & Display Sanitization**: Untrusted metadata strings and download filenames strip control characters, path separators, BiDi overrides/isolates (`U+061C`, `U+200E–200F`, `U+202A–202E`, `U+2066–2069`), zero-width spoofing codepoints, and neutralize Windows OS-reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1–9`, `LPT1–9`).
9. **Continuous Supply-Chain & Parser Assurance**: All GitHub Actions are pinned to 40-character commit SHAs; `cargo-deny` (`advisories`, `licenses`, `sources`) and `Cargo.lock`-anchored `wasm-bindgen` host/guest verification run on every push; nightly maintenance runs coverage-guided `libFuzzer` + ASan targets (`crates/bleach-fuzz/`) plus a 1,500-case deterministic mutation regression suite.

---

## Honest Limitations (What Container Scrubbing Cannot Fix)

- **Visible Content & Geolocation**: Re-synthesizing pixels removes EXIF/XMP/C2PA/alpha-smuggling, not what is visible in the photo (landmarks, reflections, text, backgrounds).
- **Robust Perceptual / Adversarial Watermarks & Stylometry**: Pixel re-synthesis + optional ±2 LSB CSPRNG perturbation disrupts sensor PRNU and exact file/bit hashes, not robust semantic watermarks engineered to survive heavy re-compression, nor author prose stylometry.
- **JPEG Encoder Statistical Identifiability**: JPEG exports choose from 13 quality variants (`85–97`, or deterministic `92` when `--uniform-encoder` / `Uniform quality (92)` is enabled). BLEACH output remains statistically identifiable in aggregate; this is an intentional trade-off versus shipping a full steganographic encoder-portrait randomizer.
- **OOXML XML Entity Policy**: General XML entity definitions are **never expanded** (`&lol9;` etc. pass through as literal text), and external DTD/entity fetching is impossible by construction (zero network). Single extracted XML text runs are capped at 256 KiB with lossy truncation noted.
- **VBA Macro Analysis**: VBA macro contents (`vbaProject.bin`) are detected and stripped from OOXML archives, with at most a bounded 4 KiB shallow ASCII string harvest labeled heuristic; BLEACH **never** deep-parses Compound File Binary (CFB) sector/FAT structures and does not semantically analyze VBA code.
- **PDF Structural Revision Counting**: Revision counting (`%%EOF`) is structural-best-effort (including one-hop indirect `/Length` resolution); adversarial stream nesting can degrade the reported count, but **never** inflates `verified_clean`—scrubbing always collapses output to a single revision (`%%EOF == 1`).
- **Downstream Platform Re-Tagging**: Uploading a clean copy to social platforms, chat apps, or email providers can re-attach account, upload-time, and re-encoding metadata on the receiver side.
- **Unsupported Containers**: `HEIC`/`HEIF`, `AVIF`, `GIF`, `OGG`, `WebM`, video streams, encrypted PDFs (`/Encrypt`), and `RF64` 64-bit WAV files are explicitly refused rather than partially sanitized.
- **MP3 Lossless Frame Scrubbing**: MP3 scrubbing strips ID3v2/v2.4 footers, ID3v1, Lyrics3v2, APEv2, and verified Xing/LAME headers without lossy transcoding; Huffman psychoacoustic encoder traits remain unless transcoded.

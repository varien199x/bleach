# Security Policy & Pre-Launch Assurance

## Threat Model & Invariants

BLEACH is designed for untrusted, potentially adversarial files and text processed strictly inside local memory:

1. **Provably Zero Network Egress**: `app/index.html` enforces `connect-src 'none'`, `object-src 'none'`, `base-uri 'none'`, and `form-action 'none'`. WebAssembly is loaded from an inlined ES module via `initSync` with zero `fetch()` or `XMLHttpRequest` calls.
2. **Strict CSP (`style-src 'self'`)**: Zero inline `style=` attributes, zero `dangerouslySetInnerHTML`, zero `innerHTML`, zero `eval`, and zero `new Function`.
3. **Fail-Closed Entropy**: PRNU pixel perturbation uses `getrandom::fill` directly and returns an error if OS/WebCrypto CSPRNG is unavailable—never falling back to deterministic or zero seeds.
4. **Magic-Byte Sniffing & Safety Budgets**: File formats are determined exclusively from magic bytes (`MAX_FILE_BYTES = 100 MiB`, `MAX_TEXT_BYTES = 16 MiB`, `MAX_IMAGE_PIXELS = 48 MP`, `MAX_DECOMPRESSED_BYTES = 8 MiB`). `blob:` preview URLs are created only after Rust magic-byte verification and size validation (`<= 25 MiB`), and revoked on clear, unmount, `pagehide`, `pageshow` (`bfcache`), and `beforeunload`.
5. **Filename & Display Sanitization**: Untrusted metadata strings and download filenames strip control characters, path separators, BiDi overrides/isolates (`U+061C`, `U+200E–200F`, `U+202A–202E`, `U+2066–2069`), and zero-width spoofing codepoints.
6. **Zero Persistence**: BLEACH never writes to `localStorage`, `sessionStorage`, cookies, or `IndexedDB`.

## Limitations

- **Encrypted / Password-Protected PDFs**: Encrypted PDFs cannot be structurally decoded without the key and will fail closed rather than emitting corrupted output.
- **Perceptual / Stylometric Fingerprints**: Text scrubbing removes invisible Unicode steganography, BiDi traps, exotic whitespace, and homoglyphs, but does not paraphrase author prose style or word-choice watermarks. Image pixel re-synthesis + optional ±2 LSB CSPRNG perturbation disrupts sensor PRNU and exact perceptual hashes, but is not a defense against robust semantic/adversarial watermarks designed to survive heavy re-compression.
- **MP3 Lossless Frame Scrubbing**: MP3 scrubbing strips ID3v2/ID3v1/APEv2 containers and neutralizes `LAME`/`Xing`/`Info`/`Lavf` encoder markers without lossy re-encoding; psychoacoustic encoder fingerprints inherent in Huffman quantization tables remain unless transcoded.

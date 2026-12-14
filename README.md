# BLEACH

**100% offline, zero-network Rust + WebAssembly forensic X-ray and sterile file/text rebuilder.**

Paste text or drop a photo, PDF, or audio file to expose every invisible tracking artifact—zero-width watermarks, Unicode tag blocks, homoglyphs, EXIF GPS/serial numbers, XMP, IPTC, ICC profiles, C2PA Content Credentials, PDF incremental revision history, embedded JavaScript/URI beacons, ID3/BWF/Vorbis/MP4 tags, and post-EOF trailing payloads—then export a verified sterile copy in 1 click with provably zero network egress (`connect-src 'none'`).

![BLEACH Photo Forensic X-Ray and Dev View](docs/screenshots/bleach-photo-dev.png)

---

## Capabilities

### 1. Text Canary-Trap X-Ray & Auto-Decoder
- **Detects & highlights inline**:
  - Zero-width steganography (`U+200B–200D`, `U+2060–2064`, `U+FEFF`, `U+00AD`, `U+034F`, `U+180E`)
  - Variation Selectors (`U+FE00–FE0F`, `U+E0100–E01EF`)
  - Unicode Tag Blocks (`U+E0000–E007F` — commonly used in invisible LLM/corporate watermarks)
  - Bidirectional overrides & isolates (`U+061C`, `U+200E–200F`, `U+202A–202E`, `U+2066–2069`)
  - Exotic whitespace (`U+00A0`, `U+2000–200A`, `U+2028–2029`, `U+202F`, `U+205F`, `U+3000`)
  - Mixed-script Cyrillic/Greek homoglyph substitutions (while preserving legitimate pure Cyrillic/Greek prose)
- **Automatic hidden payload decoding**: Unicode Tag ASCII streams, Variation Selector byte steganography, and 8-bit/7-bit/2-bit zero-width binary schemes.
- **1-click sterile output**: exact character/byte delta and before/after SHA-256 verification.

![BLEACH Text Canary-Trap UV X-Ray](docs/screenshots/bleach-text-xray.png)

### 2. Image Forensic X-Ray & Pixel Re-Synthesis (`PNG`, `JPEG`, `WebP`)
- **Binary container parsing**: EXIF IFD0/ExifIFD/GPSInfo (decimal GPS lat/lon, camera make/model, body & lens serial numbers, lens model, capture timestamps, artist, software), Adobe XMP, IPTC/Photoshop IRB, ICC color profiles, PNG `tEXt`/`iTXt`/`zTXt` (with bounded zlib inflation)/`eXIf`/`iCCP`/`tIME`/`caBX`, JPEG `APP1`–`APP15`/`COM`, C2PA/JUMBF Content Credentials (`APP11`/`caBX`/`C2PA`), and post-`EOI`/`IEND`/RIFF trailing payloads.
- **True pixel re-synthesis**: decodes raw RGBA pixels (baking EXIF orientation into the pixel matrix) and encodes a brand-new container from scratch—destroying every metadata segment and trailing byte.
- **Optional PRNU & perceptual-hash disruption**: fail-closed CSPRNG (`getrandom`) calibrated ±2 LSB channel perturbation to disrupt camera sensor PRNU fingerprints and exact perceptual hashes.
- **Dev View diagnostics**: 48-block Shannon byte entropy profile, RGB LSB bit-plane ratios, R-channel transition rate, and Pairs-of-Values chi-square uniformity score.

### 3. PDF Forensic X-Ray & Deep Scrub (`PDF`)
- **Structural inspection**: counts all `%%EOF` incremental revision markers (exposing deleted/unredacted historical revisions still embedded in the file), parses `/Info` dictionaries, FlateDecode-inflated `/Metadata` XMP streams, `/JavaScript`/`/JS`, `/OpenAction`/`/AA`, `/Launch`, external `/URI` tracking beacons, `/SubmitForm`/`/GoToR`, `/Annots`, `/EmbeddedFile`, `/ID` trailer fingerprints, `/BaseFont` 6-letter subset prefixes, and trailing bytes after final `%%EOF`.
- **Two sanitization modes**:
  - **Structural Deep Scrub**: collapses stacked revisions into a clean single-revision (`%%EOF` = 1) PDF with freshly generated `xref`, stripping `/Info`, XMP, `/ID`, scripts, URIs, annotations, font-subset prefixes, and trailing bytes.
  - **Nuclear Flatten**: synthesizes a minimal single-revision PDF 1.4 with standard built-in Helvetica, eliminating all embedded resources and revision history.

### 4. Audio Container Inspector & Lossless Scrubber (`WAV`, `MP3`, `FLAC`, `MP4/M4A`)
- **WAV**: inspects `LIST/INFO`, Broadcast Wave `bext`, `id3 `, `JUNK`/ancillary chunks, and trailing bytes; rebuilds keeping only `fmt ` + `data`.
- **MP3**: inspects ID3v2.2/2.3/2.4 frames, ID3v1, APEv2, and `LAME`/`Xing`/`Info` encoder fingerprints; strips tags and neutralizes encoder fingerprints while preserving MPEG frames.
- **FLAC**: inspects `VORBIS_COMMENT` vendor/tags, `PICTURE`, `APPLICATION`, `CUESHEET`, `PADDING`; rebuilds keeping only `STREAMINFO` + raw audio frames.
- **MP4 / M4A**: inspects `udta`/`meta`/`ilst` atoms (including `apID`, `ownr`, `©too`, `©ART`), `uuid` XMP boxes, and `free`/`skip` slack; strips metadata boxes and relocates every `stco`/`co64` chunk offset so playback stays intact.

### 5. Instant 1-Click Booby-Trapped Live Demo Mode
Built-in local WASM generators produce authentic booby-trapped samples (Leica JPEG with GPS + body serial + XMP + C2PA + post-EOI payload; memo text with Unicode Tag + zero-width binary + BiDi + homoglyphs; multi-revision PDF with JS + URI beacon; PCM WAV with INFO + BWF `bext`) so anyone visiting a static deployment can test the full UV X-Ray and sterile scrub loop in 3 seconds.

---

## Architecture & Security Guarantees

- **Strict CSP & Provable Zero Egress**:
  ```
  default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self';
  img-src 'self' blob:; media-src 'self' blob:; font-src 'self';
  connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none';
  ```
  WebAssembly bytes are inlined into a local ES module (`app/src/wasm/wasm_bytes.ts`) and instantiated via `initSync`, so BLEACH makes **0 `fetch()` or `XHR` calls** even to `'self'`.
- **Self-Hosted Assets Only**: 5 local Latin `.woff2` fonts (`Jost`, `Barlow`, `SUSE Mono`) and inline SVG icons—zero CDN requests.
- **Zero Storage Persistence**: zero `localStorage`, `sessionStorage`, or `IndexedDB`; `pagehide`, `pageshow` (`bfcache`), and `beforeunload` wipe loaded buffers and revoke all `blob:` object URLs.
- **Decompression-Bomb & Fuzz Hardened**: hard caps on file size (`100 MiB`), image pixel count (`48 MP`), and zlib inflation (`8 MiB`), with fail-closed `getrandom` CSPRNG and panic-free bounds-checked parsers.

---

## Quick Start

### Prerequisites
- Rust toolchain with `wasm32-unknown-unknown` target + `wasm-bindgen-cli` (`0.2.130`)
- Node.js `>= 22`

### Build & Run Locally
```bash
# 1. Build WebAssembly core (inlined for connect-src 'none'), CLI, and React/Vite app
npm run build

# 2. Preview the static production bundle
npm --prefix app run preview
```

### Standalone CLI (`bleach`)
```bash
# Generate a booby-trapped photo locally
./target/release/bleach demo --kind image -o sample.jpg

# Run forensic X-Ray inspection
./target/release/bleach inspect sample.jpg

# Scrub and verify 0 surviving metadata artifacts (optional --prnu for images, --nuclear for PDFs)
./target/release/bleach scrub sample.jpg --prnu -o clean.jpg
./target/release/bleach scrub document.pdf --nuclear -o clean.pdf

# Inspect & sterilize text
./target/release/bleach text memo.txt --sterile-only
```

---

## Reproducible Verification

```bash
# Pure-Rust unit, roundtrip (0 surviving artifacts), and malformed/fuzz panic-freedom tests
cargo test --workspace

# Vitest WASM integration + static strict-CSP / no-inline-style / no-network checks
npm --prefix app run test

# Live headless Chrome E2E on app/dist (verifies 0 console/CSP errors, 0 fetch/XHR,
# connect-src 'none' actively blocking fetch('/'), 5/5 fonts loaded, 0 storage, desktop & mobile viewports)
node scripts/e2e-browser.mjs
```

## Repository Layout

```text
crates/
  bleach-core/   # Pure-Rust forensic parsers, decoders, pixel/PDF/audio rebuilders & demo generators
  bleach-wasm/   # wasm-bindgen bindings compiled to wasm32-unknown-unknown
  bleach-cli/    # Standalone offline CLI binary (`bleach`)
app/             # Minimal React + Vite Obsidian Chiral Library frontend (strict CSP, zero inline styles)
scripts/         # WASM-inliner for connect-src 'none' & live headless Chrome CDP E2E runner
docs/screenshots # Verified desktop & mobile E2E captures
```

## License

MIT

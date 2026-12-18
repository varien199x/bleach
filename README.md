# BLEACH

**100% offline, zero-network Rust + WebAssembly forensic X-ray and container/text sanitizer.**

Live static deployment (GitHub Pages): https://varien199x.github.io/bleach/

Drop a supported file or paste text to expose invisible container metadata, tracked draft history, and Unicode canary traps—then rebuild a verified clean copy locally with zero network egress (`connect-src 'none'; worker-src 'self'`).

![BLEACH Photo Forensic X-Ray and Dev View](docs/screenshots/bleach-photo-dev.png)

---

## Supported Formats & Coverage

BLEACH sniffs files strictly from magic bytes and **refuses unsupported formats loudly** (never silently passing through or marking an unsupported file clean).

| Format | What BLEACH Exposes | How BLEACH Rebuilds |
|---|---|---|
| **Text** | Zero-width (`U+200B–200D`, `U+2060–2064`, `U+FEFF`, `U+00AD`, `U+034F`, `U+180E`), Variation Selectors (`U+FE00–FE0F`, `U+E0100–E01EF`), Unicode Tag Blocks (`U+E0000–E007F`), BiDi overrides/isolates, exotic whitespace & hyphens (`U+2010`/`2011`/`2212`), NFD combining canaries, Fullwidth/Math-alphanumeric & Cyrillic/Greek homoglyphs; auto-decodes Tag, VS-byte, and ZWC binary payloads (`O(N)` worst-case). | Canonical sterile UTF-8 output with exact before/after diff count. |
| **PNG / JPEG / WebP / TIFF** | EXIF (`IFD0`/`ExifIFD`/`GPSInfo` decimal coords, camera make/model, body & lens serials, timestamps, artist, software, `0x927C` MakerNote, `IFD1` embedded uncropped thumbnail with IFD cycle protection), XMP (including compressed PNG `iTXt`), IPTC, ICC profiles, PNG `tEXt`/`zTXt`/`eXIf`/`tIME`/`caBX`, JPEG `APP1–15`/`COM`, C2PA/JUMBF manifests, post-EOF trailing payloads, RGB LSB bit-plane stats. | Full pixel re-synthesis (bakes EXIF orientation into pixels, zeroes covert RGB on `alpha == 0` pixels, CSPRNG-jittered JPEG quality `85–97` or deterministic quality `92` via `--uniform-encoder` / UI toggle, plus optional CSPRNG ±2 LSB PRNU perturbation). |
| **PDF** | Best-effort structural stream-skipping `%%EOF` incremental revision count (with one-hop indirect `/Length N G R` resolution), `/Info`, FlateDecode XMP `/Metadata`, PDF 1.5+ `/ObjStm` compressed objects, ISO `#XX`-escaped `/Name` obfuscation (`/#4A#53`, `/#55#52#49`), `/JavaScript`/`/JS`, `/OpenAction`/`/AA`, `/Launch`, `/URI`, `/SubmitForm`/`/GoToR`/`/GoToE`/`/XFA`, `/Annots`, `/EmbeddedFile`, `/ID`, font-subset prefixes, `/Encrypt` (fail-closed), trailing bytes. | Single-revision (`%%EOF = 1`) clean structural rebuild with fail-safe Nuclear Flatten escalation (or explicit Nuclear Flatten toggle). |
| **DOCX / XLSX / PPTX (OOXML)** | `docProps/core.xml` (author, lastModifiedBy, timestamps, revision count), `docProps/app.xml` (company, manager, editing time, app), `custom.xml`, embedded thumbnails, reviewer comments, VBA macros (`vbaProject.bin` — detected & shallow-harvested without CFB parsing), Word tracked deletions (`<w:del>` deleted draft text) & insertions (`<w:ins>`), `w:rsid*` session fingerprints, ZIP timestamps/extra fields, trailing bytes. Zero XML entity expansion; global cumulative decompression budget enforced. | Rebuilds sterile ZIP archive (CRC-verified, `1980-01-01` normalized timestamps, stripped props/comments/thumbnails/macros/tracked-deletions/`w:rsid*`). |
| **WAV / MP3 / FLAC / MP4-M4A** | WAV (`LIST/INFO`, BWF `bext`, `id3 `, trailing bytes; `RF64` fail-closed), MP3 (stacked `ID3v2` + v2.4 footers, `ID3v1`, `Lyrics3v2`, `APEv2`, verified `Xing`/`LAME` headers), FLAC (`VORBIS_COMMENT`, `PICTURE`, `PADDING`, `APPLICATION`, `CUESHEET`), MP4/M4A (`udta`/`meta`/`ilst`, `uuid`, `free`/`skip`, plus `mvhd`/`tkhd`/`mdhd` creation/modification timestamps). | Lossless container rebuild preserving audio payload (`fact` kept for non-PCM WAV; multi-`mdat` `stco`/`co64` offset relocation + timestamp zeroing on MP4). |

**Unsupported (explicitly refused):** `HEIC`/`HEIF`, `AVIF`, `GIF`, `OGG`, `WebM`/video containers, encrypted PDFs (`/Encrypt`), legacy binary Office (`.doc`/`.xls`/`.ppt`), generic `.zip` archives, and `RF64` WAV.

---

## Tamper-Evident Receipts (`bleach.receipt.v2`)

Every scrub emits an Ed25519-signed canonical JSON receipt (`bleach.receipt.v2`) binding `input_sha256`, `output_sha256`, build commit SHA, options, finding reconciliation counts, and `verified_clean`:
- **CLI with `--receipt-key <path>`**: signs with your persistent 32-byte Ed25519 seed (`key_mode: "configured"`).
- **CLI without `--receipt-key` & Web/WASM**: signs with a fresh fail-closed CSPRNG ephemeral key (`key_mode: "ephemeral"`) and embeds `public_key_b64` — proves integrity since signing, not signer identity (preserving zero-storage in browser).
- **Batch mode**: emits a `bleach.batch-receipt.v2` bundle with per-file receipts, `skipped_entries` (basenames only, never full paths), and `receipts_manifest_sha256`.

```bash
# Verify any receipt locally (exit 0 = valid, exit 1 = tampered/invalid)
bleach receipt --verify photo-receipt.json
bleach receipt --verify photo-receipt.json --pubkey <BASE64_ED25519_PUBKEY>
```

---

## What Scrubbing Does — And Does Not — Protect

BLEACH destroys **container metadata, embedded revision/deletion history, active scripts, trailing payloads, and invisible Unicode steganography**, and re-scans every output before reporting `verified_clean`.

It **cannot** erase:
- Identifying details visible in the image/document itself (landmarks, text, faces, backgrounds).
- Robust adversarial/semantic watermarks designed to survive re-encoding, or author prose stylometry.
- New metadata added later by platforms (social networks, chat apps, email relays) after you upload the file.
- Aggregate statistical identifiability of BLEACH's JPEG encoder outputs (randomized quality `85–97` widens variance but is not a steganographic encoder randomizer).

See [SECURITY.md](SECURITY.md) for the full threat model, honest limitations, and Private Vulnerability Reporting link, and [RELEASE.md](RELEASE.md) for multi-platform release artifacts (`linux-x86_64` musl static, `macos-universal2`, `windows-x86_64`, `web-dist`) and `minisign` verification.

---

## Standalone CLI (`bleach`) & Automation

This branch also contains an opt-in, CLI-only `--mask-faces` experiment. It can
miss faces even when the command succeeds; every output requires visual review.
See [the face-masking handoff](experiments/face-masking/README.md) for setup,
model and fixture attribution, measured limitations, and suggested next work.
`verified_clean` and receipt verification do not certify anonymity.

```bash
# Build reproducible locked CLI + WASM + web app
npm run build

# Inspect a file
./target/release/bleach inspect photo.jpg

# Scrub single file + signed receipt (exit 0 = clean, 2 = residual findings, 1 = error)
./target/release/bleach scrub photo.jpg --prnu --receipt photo-receipt.json -o photo-clean.jpg
./target/release/bleach scrub photo.jpg --jpeg --uniform-encoder --receipt-key ./ed25519.key --receipt photo-receipt.json -o photo-clean.jpg
./target/release/bleach scrub brief.pdf --nuclear -o brief-clean.pdf
./target/release/bleach scrub draft.docx -o draft-clean.docx

# Batch scrub (deterministic sorted order; skips symlinks & non-recursive by default; never overwrites)
./target/release/bleach scrub ./inbox --batch --out ./clean --receipt ./clean/receipts.json
./target/release/bleach scrub ./inbox --batch --recursive --follow-links --out ./clean --receipt ./clean/receipts.json

# Verify signed receipt
./target/release/bleach receipt --verify photo-receipt.json

# Text canary X-ray / sterile stdout
./target/release/bleach text memo.txt --sterile-only

# Generate local booby-trapped demo samples
./target/release/bleach demo --kind docx -o sample.docx
```

---

## Verification & Fuzzing

BLEACH combines **per-push CI**, **coverage-guided nightly fuzzing** (`crates/bleach-fuzz/` with `cargo-fuzz` / `libFuzzer` + ASan across `fuzz_pdf`, `fuzz_image_exif`, `fuzz_ooxml`, `fuzz_text` and automatic crash-artifact upload), and a **deterministic 1,500-case mutation regression suite**:

```bash
# Pure-Rust unit, security, O(N) perf, CLI batch, and 1,500-case deterministic regression suite + strict clippy
cargo test --locked --workspace --release
cargo clippy --locked --workspace --all-targets -- -D warnings

# Supply-chain advisories, license, and source checks
cargo deny check advisories licenses sources

# Host vs Cargo.lock wasm-bindgen verification
node scripts/check-wasm-bindgen.mjs

# Vitest WASM integration, Ed25519 receipt verify, exact CSP string equality & zero-network static checks
npm --prefix app run test

# Live adversarial headless Chrome E2E (Web Worker isolation, connect-src 'none' live fetch block,
# polyglot HTML-as-JPG refusal, HEIC refusal, XSS text safety, IHDR screenshot dimension validation)
node scripts/e2e-browser.mjs
```

## License

MIT

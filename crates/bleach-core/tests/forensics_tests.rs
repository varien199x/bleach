use bleach_core::demo::{
    generate_demo_audio, generate_demo_docx, generate_demo_image, generate_demo_pdf,
    generate_demo_text,
};
use bleach_core::text::{
    encode_unicode_tag_watermark, encode_zero_width_binary, inspect_and_scrub_text,
};
use bleach_core::receipt::canonical_payload_bytes;
use bleach_core::{
    BleachError, FileFormat, ProvenanceClass, ScrubOptions, compute_batch_manifest_sha256,
    inspect_file, sanitize_filename, scrub_file, scrub_file_with_key, verify_receipt_json,
};
use flate2::Compression;
use flate2::write::ZlibEncoder;
use image::codecs::png::PngEncoder;
use image::{ColorType, ImageEncoder};
use std::io::Write;

fn png_chunk(ctype: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + data.len());
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(ctype);
    out.extend_from_slice(data);
    let mut crc = 0xFFFF_FFFFu32;
    for &b in ctype.iter().chain(data.iter()) {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    out.extend_from_slice(&(!crc).to_be_bytes());
    out
}

fn mp4_box(fourcc: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(8 + payload.len());
    b.extend_from_slice(&((8 + payload.len()) as u32).to_be_bytes());
    b.extend_from_slice(fourcc);
    b.extend_from_slice(payload);
    b
}

#[test]
fn text_demo_detects_decodes_and_sterilizes_zero_survivors() {
    let raw = generate_demo_text();
    let report = inspect_and_scrub_text(&raw).expect("inspect demo text");

    assert!(report.stats.unicode_tags_removed > 0);
    assert!(report.stats.invisible_removed > 0);
    assert!(report.stats.bidi_removed > 0);
    assert!(report.stats.exotic_whitespace_normalized >= 2);
    assert!(report.stats.homoglyphs_normalized >= 3);

    let decoded_texts: Vec<&str> = report
        .decoded_payloads
        .iter()
        .map(|p| p.decoded_text.as_str())
        .collect();
    assert!(decoded_texts.iter().any(|t| t.contains("LEAK-ID:ENG-4092")));
    assert!(decoded_texts.iter().any(|t| t.contains("CANARY#77")));

    let verify = inspect_and_scrub_text(&report.sterile_text).expect("verify sterile text");
    assert_eq!(verify.stats.total_artifacts, 0);
    assert!(verify.findings.is_empty());
    assert!(verify.decoded_payloads.is_empty());
    assert!(verify.sterile_text.contains("review the confidential rollout schedule"));
}

#[test]
fn text_hardened_confusables_nfc_hyphens_and_zwj_delimited_binary() {
    // Fullwidth + Mathematical Bold + NFD e+U+0301 + U+2011 non-breaking hyphen + ZWJ-delimited "OK"
    let mut zwj_ok = String::new();
    for (idx, &b) in b"OK!".iter().enumerate() {
        if idx > 0 {
            zwj_ok.push('\u{200D}');
        }
        for shift in (0..8).rev() {
            zwj_ok.push(if (b >> shift) & 1 == 1 {
                '\u{200C}'
            } else {
                '\u{200B}'
            });
        }
    }
    let trap = format!("Resum\u{0065}\u{0301}\u{2011}\u{FF21}\u{1D401}{zwj_ok}");
    let rep = inspect_and_scrub_text(&trap).expect("inspect hardened text");
    assert_eq!(rep.sterile_text, "Resum\u{00E9}-AB");
    assert!(
        rep.decoded_payloads.iter().any(|p| p.decoded_text == "OK!"),
        "expected ZWJ-delimited binary payload decoded, got {:?}",
        rep.decoded_payloads
    );
    let verify = inspect_and_scrub_text(&rep.sterile_text).expect("verify");
    assert_eq!(verify.stats.total_artifacts, 0);
}

#[test]
fn text_variation_selector_steganography_decodes() {
    let secret = b"VS-SECRET";
    let mut carrier = String::from("Clean sentence.");
    for &b in secret {
        let ch = if b < 16 {
            char::from_u32(0xFE00 + b as u32).unwrap()
        } else {
            char::from_u32(0xE0100 + (b as u32 - 16)).unwrap()
        };
        carrier.push(ch);
    }
    let report = inspect_and_scrub_text(&carrier).expect("inspect vs");
    assert_eq!(report.stats.variation_selectors_removed, secret.len());
    assert!(report.decoded_payloads.iter().any(|p| p.decoded_text == "VS-SECRET"));
    assert_eq!(report.sterile_text, "Clean sentence.");
}

#[test]
fn text_preserves_legitimate_pure_cyrillic_prose() {
    let cyrillic = "Привет мир, это обычный текст на русском языке.";
    let report = inspect_and_scrub_text(cyrillic).expect("inspect pure cyrillic");
    assert_eq!(report.stats.homoglyphs_normalized, 0);
    assert_eq!(report.sterile_text, cyrillic);
}

#[test]
fn image_demo_jpeg_exposes_gps_serial_xmp_c2pa_trailing_and_scrubs_clean() {
    let raw = generate_demo_image();
    let report = inspect_file(&raw).expect("inspect demo jpeg");
    assert_eq!(report.format, FileFormat::Jpeg);

    let titles: Vec<&str> = report.findings.iter().map(|f| f.title.as_str()).collect();
    assert!(titles.iter().any(|t| t.contains("GPS")));
    assert!(titles.iter().any(|t| t.contains("Body Serial")));
    assert!(titles.iter().any(|t| t.contains("XMP")));
    assert!(titles.iter().any(|t| t.contains("C2PA")));
    assert!(titles.iter().any(|t| t.contains("Trailing Data")));
    assert!(report.decoded_payloads.iter().any(|p| p.decoded_text.contains("BLEACH-TRAILING-CANARY")));
    assert!(report.bit_plane.is_some());

    for prnu in [false, true] {
        let (sterile, result) = scrub_file(
            &raw,
            ScrubOptions {
                prnu_perturbation: prnu,
                prefer_jpeg: false,
                pdf_nuclear_flatten: false,
                uniform_encoder: false,
            },
        )
        .expect("scrub demo jpeg");
        assert_eq!(result.surviving_findings, 0);
        assert!(result.removed_findings >= 8);
        assert!(!sterile.windows(12).any(|w| w == b"SN-9482710-X"));
        assert!(!sterile.windows(11).any(|w| w == b"Elena Vance"));
        assert!(!sterile.windows(4).any(|w| w == b"c2pa"));
    }
}

#[test]
fn image_png_alpha0_rgb_smuggling_and_compressed_itxt_xmp_are_purged() {
    // 4x4 RGBA PNG where pixel (0,0) has alpha=0 but smuggles secret RGB=(222, 173, 190)!
    let mut pixels = vec![10u8; 4 * 4 * 4];
    pixels[0] = 222;
    pixels[1] = 173;
    pixels[2] = 190;
    pixels[3] = 0; // fully transparent!
    for i in 1..16 {
        pixels[i * 4 + 3] = 255;
    }

    let mut base_png = Vec::new();
    PngEncoder::new(&mut base_png)
        .write_image(&pixels, 4, 4, ColorType::Rgba8.into())
        .expect("encode png");

    // Inject zlib-compressed iTXt XMP chunk (compression_flag=1, compression_method=0)
    let xmp_xml = b"<x:xmpmeta><rdf:RDF><rdf:Description dc:creator=\"HiddenXmpAuthor\"/></rdf:RDF></x:xmpmeta>";
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(xmp_xml).unwrap();
    let z_xmp = enc.finish().unwrap();
    let mut itxt = b"XML:com.adobe.xmp\0\x01\x00\0\0".to_vec();
    itxt.extend_from_slice(&z_xmp);

    // Inject eXIf chunk with IFD0 + MakerNote (0x927C) + IFD1 embedded thumbnail pointer!
    let mut tiff = Vec::new();
    tiff.extend_from_slice(b"II\x2A\x00");
    tiff.extend_from_slice(&8u32.to_le_bytes()); // IFD0 at offset 8
    tiff.extend_from_slice(&1u16.to_le_bytes()); // 1 entry
    // Tag 0x927C MakerNote, UNDEFINED(7), count=12, offset=32
    tiff.extend_from_slice(&0x927Cu16.to_le_bytes());
    tiff.extend_from_slice(&7u16.to_le_bytes());
    tiff.extend_from_slice(&12u32.to_le_bytes());
    tiff.extend_from_slice(&32u32.to_le_bytes());
    // Next IFD (IFD1 thumbnail) at offset 44
    tiff.extend_from_slice(&44u32.to_le_bytes());
    // Pad to 32
    while tiff.len() < 32 {
        tiff.push(0);
    }
    tiff.extend_from_slice(b"MAKER-SN-777");
    // IFD1 at offset 44: 1 thumbnail tag
    tiff.extend_from_slice(&1u16.to_le_bytes());
    tiff.extend_from_slice(&[0u8; 16]);

    let split_at = base_png.len() - 12;
    let mut booby = base_png[..split_at].to_vec();
    booby.extend_from_slice(&png_chunk(b"iTXt", &itxt));
    booby.extend_from_slice(&png_chunk(b"eXIf", &tiff));
    booby.extend_from_slice(&base_png[split_at..]);

    let rep = inspect_file(&booby).expect("inspect hardened png");
    assert!(
        rep.findings.iter().any(|f| f.detail.contains("HiddenXmpAuthor")),
        "compressed iTXt XMP should inflate and surface author: {:?}",
        rep.findings
    );
    assert!(
        rep.findings.iter().any(|f| f.title.contains("MakerNote")),
        "MakerNote 0x927C should be detected"
    );
    assert!(
        rep.findings.iter().any(|f| f.title.contains("IFD1")),
        "IFD1 embedded thumbnail should be detected"
    );

    let (sterile, res) = scrub_file(&booby, ScrubOptions::default()).expect("scrub png");
    assert_eq!(res.surviving_findings, 0);

    // Verify transparent pixel (0,0) had its covert RGB bytes wiped to (0,0,0,0)!
    let decoded = image::load_from_memory(&sterile).expect("decode sterile png").to_rgba8();
    let p0 = decoded.get_pixel(0, 0).0;
    assert_eq!(p0, [0, 0, 0, 0], "alpha=0 covert RGB smuggling must be zeroed");
}

#[test]
fn pdf_hex_name_escapes_objstm_endobj_in_stream_and_encrypt_fail_closed() {
    // 1. Hex-escaped /#4A#53 (JS) and /#55#52#49 (URI) + literal `endobj` inside binary stream + /ObjStm!
    let objstm_inner = b"11 0 12 38 << /Author (ObjStmSecretAuthor) >> << /S /#4A#53 /#4A#53 (app.alert(1)) >>";
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(objstm_inner).unwrap();
    let z_objstm = enc.finish().unwrap();

    let stream_with_endobj = b"BT /F1 12 Tf (Hello endobj world) Tj ET";
    let mut pdf = Vec::new();
    pdf.extend_from_slice(b"%PDF-1.5\n");
    pdf.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R /#4F#70#65#6E#41#63#74#69#6F#6E 6 0 R >>\nendobj\n");
    pdf.extend_from_slice(b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n");
    pdf.extend_from_slice(b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>\nendobj\n");
    pdf.extend_from_slice(format!("4 0 obj\n<< /Length {} >>\nstream\n", stream_with_endobj.len()).as_bytes());
    pdf.extend_from_slice(stream_with_endobj);
    pdf.extend_from_slice(b"\nendstream\nendobj\n");
    pdf.extend_from_slice(b"6 0 obj\n<< /S /#55#52#49 /#55#52#49 (https://obfuscated.invalid/p) >>\nendobj\n");
    pdf.extend_from_slice(
        format!(
            "10 0 obj\n<< /Type /ObjStm /N 2 /First 10 /Filter /FlateDecode /Length {} >>\nstream\n",
            z_objstm.len()
        )
        .as_bytes(),
    );
    pdf.extend_from_slice(&z_objstm);
    pdf.extend_from_slice(b"\nendstream\nendobj\n");
    pdf.extend_from_slice(b"trailer\n<< /Size 13 /Root 1 0 R >>\nstartxref\n0\n%%EOF\n");

    let rep = inspect_file(&pdf).expect("inspect obfuscated pdf");
    assert!(
        rep.findings.iter().any(|f| f.title.contains("OpenAction")),
        "hex-escaped /#4F#70#65#6E#41#63#74#69#6F#6E must be detected"
    );
    assert!(
        rep.findings.iter().any(|f| f.detail.contains("https://obfuscated.invalid/p")),
        "hex-escaped /#55#52#49 must be detected"
    );
    assert!(
        rep.findings.iter().any(|f| f.detail.contains("ObjStmSecretAuthor")),
        "author inside /ObjStm must be unpacked and detected"
    );
    assert!(
        rep.findings.iter().any(|f| f.title.contains("JavaScript")),
        "hex-escaped /#4A#53 inside /ObjStm must be detected"
    );

    let (sterile, res) = scrub_file(&pdf, ScrubOptions::default()).expect("scrub obfuscated pdf");
    assert_eq!(res.surviving_findings, 0);
    assert!(!sterile.windows(18).any(|w| w == b"ObjStmSecretAuthor"));
    assert!(!sterile.windows(10).any(|w| w == b"obfuscated"));

    // 2. Encrypted PDF (/Encrypt) MUST fail closed on scrub!
    let enc_pdf = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n2 0 obj\n<< /Filter /Standard /V 2 >>\nendobj\ntrailer\n<< /Root 1 0 R /Encrypt 2 0 R >>\n%%EOF\n";
    let enc_rep = inspect_file(enc_pdf).expect("inspect encrypted pdf");
    assert!(enc_rep.findings.iter().any(|f| f.title.contains("Encrypted PDF")));
    assert!(scrub_file(enc_pdf, ScrubOptions::default()).is_err(), "encrypted PDF must fail closed");
}

#[test]
fn pdf_demo_detects_revisions_js_uri_xmp_and_scrubs_both_modes() {
    let raw = generate_demo_pdf();
    let report = inspect_file(&raw).expect("inspect demo pdf");
    assert_eq!(report.format, FileFormat::Pdf);

    for nuclear in [false, true] {
        let (sterile, res) = scrub_file(
            &raw,
            ScrubOptions {
                pdf_nuclear_flatten: nuclear,
                ..Default::default()
            },
        )
        .expect("scrub pdf");
        assert_eq!(res.surviving_findings, 0);
        assert_eq!(sterile.windows(5).filter(|w| *w == b"%%EOF").count(), 1);
        assert!(!sterile.windows(11).any(|w| w == b"Marcus Chen"));
    }
}

#[test]
fn audio_hardened_mp4_timestamps_stacked_id3_lyrics3_and_wav_fact() {
    // 1. MP4 with non-zero mvhd/tkhd/mdhd timestamps + udta + multi-mdat + stco relocation
    let mut mvhd_payload = vec![0u8; 100]; // version=0
    mvhd_payload[4..8].copy_from_slice(&3_800_000_000u32.to_be_bytes()); // creation_time
    mvhd_payload[8..12].copy_from_slice(&3_800_000_123u32.to_be_bytes()); // modification_time
    let mvhd = mp4_box(b"mvhd", &mvhd_payload);

    let ftyp = mp4_box(b"ftyp", b"M4A \x00\x00\x00\x00isom");
    let data_box = mp4_box(b"data", b"\x00\x00\x00\x01\x00\x00\x00\x00buyer@example.com");
    let apid_box = mp4_box(b"apID", &data_box);
    let ilst = mp4_box(b"ilst", &apid_box);
    let mut meta_payload = vec![0u8; 4];
    meta_payload.extend_from_slice(&ilst);
    let meta = mp4_box(b"meta", &meta_payload);
    let udta = mp4_box(b"udta", &meta);

    let placeholder_stco = mp4_box(b"stco", &[0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0]);
    let placeholder_trak = mp4_box(b"trak", &placeholder_stco);
    let mut placeholder_moov_p = mvhd.clone();
    placeholder_moov_p.extend_from_slice(&udta);
    placeholder_moov_p.extend_from_slice(&placeholder_trak);
    let placeholder_moov = mp4_box(b"moov", &placeholder_moov_p);
    let orig_mdat_offset = (ftyp.len() + placeholder_moov.len()) as u32;

    let mut stco_payload = vec![0, 0, 0, 0, 0, 0, 0, 1];
    stco_payload.extend_from_slice(&(orig_mdat_offset + 8).to_be_bytes());
    let stco = mp4_box(b"stco", &stco_payload);
    let trak = mp4_box(b"trak", &stco);
    let mut moov_p = mvhd.clone();
    moov_p.extend_from_slice(&udta);
    moov_p.extend_from_slice(&trak);
    let moov = mp4_box(b"moov", &moov_p);
    let mdat = mp4_box(b"mdat", b"\xAA\xBB\xCC\xDD");

    let mut mp4 = Vec::new();
    mp4.extend_from_slice(&ftyp);
    mp4.extend_from_slice(&moov);
    mp4.extend_from_slice(&mdat);

    let mp4_rep = inspect_file(&mp4).expect("inspect mp4");
    assert!(
        mp4_rep.findings.iter().any(|f| f.title.contains("mvhd")),
        "mvhd creation/modification timestamps must be exposed"
    );
    let (mp4_clean, mp4_res) = scrub_file(&mp4, ScrubOptions::default()).expect("scrub mp4");
    assert_eq!(mp4_res.surviving_findings, 0, "mvhd timestamps & udta must all be purged");
    let stco_pos = mp4_clean.windows(4).position(|w| w == b"stco").expect("stco kept");
    let shifted_off = u32::from_be_bytes([
        mp4_clean[stco_pos + 12],
        mp4_clean[stco_pos + 13],
        mp4_clean[stco_pos + 14],
        mp4_clean[stco_pos + 15],
    ]);
    assert_eq!(shifted_off, orig_mdat_offset + 8 - udta.len() as u32);

    // 2. MP3 with stacked ID3v2.4 (with footer flag 0x10!) + ID3v2.3 + valid MPEG frame + Lyrics3v2 + ID3v1
    let mut mp3 = Vec::new();
    // ID3v2.4 header with footer flag (0x10), body size 10 + 10-byte footer
    mp3.extend_from_slice(b"ID3\x04\x00\x10\x00\x00\x00\x0A");
    mp3.extend_from_slice(&[0u8; 10]);
    mp3.extend_from_slice(b"3DI\x04\x00\x10\x00\x00\x00\x0A");
    // Second stacked ID3v2.3 header
    mp3.extend_from_slice(b"ID3\x03\x00\x00\x00\x00\x00\x00");
    // Valid MPEG1 Layer3 stereo frame header (FF FB 90 00) + Xing offset (+36) LAME tag
    mp3.extend_from_slice(&[0xFF, 0xFB, 0x90, 0x00]);
    mp3.extend_from_slice(&[0u8; 32]); // side info
    mp3.extend_from_slice(b"Xing\x00\x00\x00\x00LAME3.100UUUUUUUUUU");
    mp3.extend_from_slice(&[0u8; 128]);
    // Lyrics3v2
    let lyr = b"LYRICSBEGININD0000200";
    mp3.extend_from_slice(lyr);
    mp3.extend_from_slice(format!("{:06}LYRICS200", lyr.len()).as_bytes());
    // ID3v1
    let mut id3v1 = [0u8; 128];
    id3v1[0..3].copy_from_slice(b"TAG");
    mp3.extend_from_slice(&id3v1);

    let mp3_rep = inspect_file(&mp3).expect("inspect stacked mp3");
    assert!(mp3_rep.findings.iter().any(|f| f.title.contains("Lyrics3v2")));
    assert!(mp3_rep.findings.iter().filter(|f| f.category == "ID3V2").count() == 2);
    let (mp3_clean, mp3_res) = scrub_file(&mp3, ScrubOptions::default()).expect("scrub stacked mp3");
    assert_eq!(mp3_res.surviving_findings, 0);
    assert!(!mp3_clean.windows(9).any(|w| w == b"LYRICS200"));
    assert_eq!(&mp3_clean[0..2], &[0xFF, 0xFB]);

    // 3. Non-PCM IEEE-float WAV preserves `fact` chunk; RF64 fails closed
    let mut fmt_float = vec![0u8; 16];
    fmt_float[0..2].copy_from_slice(&3u16.to_le_bytes()); // format=3 (IEEE float)
    let fact = 100u32.to_le_bytes();
    let pcm = [0u8; 16];
    let payload_len = 4 + (8 + fmt_float.len()) + (8 + fact.len()) + (8 + pcm.len());
    let mut wav_f = Vec::new();
    wav_f.extend_from_slice(b"RIFF");
    wav_f.extend_from_slice(&(payload_len as u32).to_le_bytes());
    wav_f.extend_from_slice(b"WAVE");
    wav_f.extend_from_slice(b"fmt ");
    wav_f.extend_from_slice(&(fmt_float.len() as u32).to_le_bytes());
    wav_f.extend_from_slice(&fmt_float);
    wav_f.extend_from_slice(b"fact");
    wav_f.extend_from_slice(&(fact.len() as u32).to_le_bytes());
    wav_f.extend_from_slice(&fact);
    wav_f.extend_from_slice(b"data");
    wav_f.extend_from_slice(&(pcm.len() as u32).to_le_bytes());
    wav_f.extend_from_slice(&pcm);
    let (wav_f_clean, wav_f_res) = scrub_file(&wav_f, ScrubOptions::default()).expect("scrub float wav");
    assert_eq!(wav_f_res.surviving_findings, 0);
    assert!(wav_f_clean.windows(4).any(|w| w == b"fact"), "non-PCM WAV must preserve fact chunk");

    let rf64 = b"RIFF\xFF\xFF\xFF\xFFWAVEfmt \x10\x00\x00\x00";
    assert!(scrub_file(rf64, ScrubOptions::default()).is_err(), "RF64 must fail closed");
}

#[test]
fn deterministic_mutation_fuzz_1500_cases_never_panic_and_enforce_zero_survivors() {
    // Valid seed corpus spanning PNG, JPEG, PDF, WAV, MP3, FLAC, MP4
    let mut png_seed = Vec::new();
    PngEncoder::new(&mut png_seed)
        .write_image(&[80u8; 8 * 8 * 4], 8, 8, ColorType::Rgba8.into())
        .unwrap();
    let mut flac_seed = b"fLaC\x80\x00\x00\x22".to_vec();
    flac_seed.extend_from_slice(&[0u8; 40]);
    let mut mp3_seed = b"ID3\x03\x00\x00\x00\x00\x00\x00\xFF\xFB\x90\x00".to_vec();
    mp3_seed.extend_from_slice(&[0u8; 64]);
    let mp4_seed = [
        mp4_box(b"ftyp", b"M4A \x00\x00\x00\x00isom"),
        mp4_box(b"moov", &mp4_box(b"mvhd", &[0u8; 100])),
        mp4_box(b"mdat", b"\x01\x02\x03\x04"),
    ]
    .concat();

    let seeds: Vec<Vec<u8>> = vec![
        png_seed,
        generate_demo_image(),
        generate_demo_pdf(),
        generate_demo_docx(),
        generate_demo_audio(),
        mp3_seed,
        flac_seed,
        mp4_seed,
    ];

    // Deterministic xorshift64* PRNG for reproducible fuzzing across CI runs
    let mut rng = 0x9E37_79B9_7F4A_7C15u64;
    let mut next_u64 = || {
        rng ^= rng >> 12;
        rng ^= rng << 25;
        rng ^= rng >> 27;
        rng.wrapping_mul(0x2545_F491_4F6C_DD1D)
    };

    for iter in 0..1500usize {
        let base = &seeds[iter % seeds.len()];
        let mut mutated = base.clone();
        let mode = (next_u64() % 5) as u8;
        match mode {
            0 => {
                // Random truncation
                let cut = (next_u64() as usize) % (mutated.len().max(1));
                mutated.truncate(cut);
            }
            1 => {
                // Random byte flips (1..=8 positions)
                let flips = 1 + (next_u64() as usize % 8);
                for _ in 0..flips {
                    if !mutated.is_empty() {
                        let idx = (next_u64() as usize) % mutated.len();
                        mutated[idx] = (next_u64() & 0xFF) as u8;
                    }
                }
            }
            2 => {
                // Inject u32::MAX / boundary values into headers
                if mutated.len() >= 16 {
                    let idx = 4 + (next_u64() as usize % (mutated.len() - 8));
                    mutated[idx..idx + 4].copy_from_slice(&0xFFFF_FFFFu32.to_be_bytes());
                }
            }
            3 => {
                // Append random trailing bytes
                let extra = 1 + (next_u64() as usize % 48);
                for _ in 0..extra {
                    mutated.push((next_u64() & 0xFF) as u8);
                }
            }
            _ => {
                // Zero-fill a random slice
                if mutated.len() >= 12 {
                    let idx = (next_u64() as usize) % (mutated.len() - 8);
                    mutated[idx..idx + 8].fill(0);
                }
            }
        }

        let _ = inspect_file(&mutated);
        if let Ok((sterile, res)) = scrub_file(&mutated, ScrubOptions::default()) {
            // Strict idempotency & zero-survivor invariant!
            assert_eq!(
                res.surviving_findings, 0,
                "fuzz iter {iter} (seed {}) left {} surviving removable findings",
                iter % seeds.len(),
                res.surviving_findings
            );
            let reinspect = inspect_file(&sterile).expect("sterile output must always remain inspectable");
            assert_eq!(
                reinspect.findings.iter().filter(|f| f.removable).count(),
                0
            );
        }
    }

    // Hostile filename & text helper verification
    let hostile = "../../etc/\u{202E}fdp.exe\u{200B}secret\x00name.jpg";
    let safe = sanitize_filename(hostile, "png");
    assert!(!safe.contains(".."));
    assert!(!safe.contains('/'));
    assert!(!safe.contains('\u{202E}'));
    assert!(!safe.contains('\u{200B}'));
    assert!(safe.ends_with("-bleach.png"));

    let combo = format!(
        "Hello{}World{}",
        encode_unicode_tag_watermark("TAG-123"),
        encode_zero_width_binary("ZW-456")
    );
    let r = inspect_and_scrub_text(&combo).unwrap();
    assert_eq!(r.sterile_text, "HelloWorld");
}

#[test]
fn pdf_structural_eof_ignores_eof_inside_binary_stream() {
    let stream_body = b"BT /F1 12 Tf (Literal %%EOF inside stream must not count as revision) Tj ET";
    let pdf = format!(
        "%PDF-1.4\n\
         1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
         2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n\
         3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>\nendobj\n\
         4 0 obj\n<< /Length {} >>\nstream\n{}\nendstream\nendobj\n\
         trailer\n<< /Size 5 /Root 1 0 R >>\nstartxref\n0\n%%EOF\n",
        stream_body.len(),
        std::str::from_utf8(stream_body).unwrap()
    );
    let rep = inspect_file(pdf.as_bytes()).expect("inspect pdf");
    assert!(
        !rep.findings
            .iter()
            .any(|f| f.title.contains("Incremental Revision")),
        "%%EOF inside a stream must not trigger incremental revision finding: {:?}",
        rep.findings
    );
}

#[test]
fn exif_circular_ifd_cycle_and_u128_overflow_never_hang() {
    // Malicious TIFF where IFD0 ExifIFD points back to IFD0 (offset 8) AND next_ifd points back to 8
    let mut tiff = Vec::new();
    tiff.extend_from_slice(b"II\x2A\x00");
    tiff.extend_from_slice(&8u32.to_le_bytes()); // IFD0 @ 8
    tiff.extend_from_slice(&2u16.to_le_bytes()); // 2 entries
    // Entry 1: ExifIFD (0x8769) -> points back to offset 8!
    tiff.extend_from_slice(&0x8769u16.to_le_bytes());
    tiff.extend_from_slice(&4u16.to_le_bytes());
    tiff.extend_from_slice(&1u32.to_le_bytes());
    tiff.extend_from_slice(&8u32.to_le_bytes());
    // Entry 2: Huge count u32::MAX with type RATIONAL (size 8) -> tests u128 overflow check
    tiff.extend_from_slice(&0x010Fu16.to_le_bytes());
    tiff.extend_from_slice(&5u16.to_le_bytes());
    tiff.extend_from_slice(&u32::MAX.to_le_bytes());
    tiff.extend_from_slice(&0xFFFF_FF00u32.to_le_bytes());
    // Next IFD -> points back to 8
    tiff.extend_from_slice(&8u32.to_le_bytes());

    let start = std::time::Instant::now();
    let rep = inspect_file(&tiff).expect("inspect circular tiff");
    assert_eq!(rep.format, FileFormat::Tiff);
    assert!(
        start.elapsed().as_millis() < 500,
        "circular IFD must terminate immediately"
    );
}

#[test]
fn text_homoglyph_segmentation_is_linear_on_adversarial_single_word() {
    // 256 KiB single unbroken word of Cyrillic 'а' + 1 ASCII 'a' (would explode under O(N^2))
    let mut big = "\u{0430}".repeat(128_000);
    big.push('a');
    let start = std::time::Instant::now();
    let rep = inspect_and_scrub_text(&big).expect("inspect large single-word homoglyph");
    assert!(
        start.elapsed().as_millis() < 2000,
        "homoglyph segmentation must stay linear O(N), took {:?}",
        start.elapsed()
    );
    assert_eq!(rep.stats.homoglyphs_normalized, 128_000);
    assert!(rep.sterile_text.bytes().all(|b| b == b'a'));
}

#[test]
fn ooxml_docx_exposes_tracked_deletions_props_comments_and_scrubs_clean() {
    let raw = generate_demo_docx();
    let rep = inspect_file(&raw).expect("inspect demo docx");
    assert_eq!(rep.format, FileFormat::Docx);
    assert!(rep.findings.iter().any(|f| f.detail.contains("Jordan Rivera")));
    assert!(rep.findings.iter().any(|f| f.detail.contains("Acme Defense Corp")));
    assert!(
        rep.decoded_payloads
            .iter()
            .any(|p| p.decoded_text.contains("AGENT-44")),
        "tracked <w:del> deletion must be decoded"
    );
    assert!(rep.findings.iter().any(|f| f.title.contains("Comments")));

    let (sterile, res) = scrub_file(&raw, ScrubOptions::default()).expect("scrub demo docx");
    assert!(res.verified_clean, "scrubbed docx must verify clean");
    assert_eq!(res.surviving_findings, 0);
    assert_eq!(res.total_post_scrub_findings, 0);
    assert_eq!(res.receipt.payload.schema, "bleach.receipt.v2");
    assert!(res.receipt.payload.verified_clean);
    assert_eq!(res.receipt.signature.alg, "Ed25519");
    assert!(!sterile.windows(8).any(|w| w == b"AGENT-44"));
    assert!(!sterile.windows(13).any(|w| w == b"Jordan Rivera"));
}

#[test]
fn tiff_image_scrub_and_unsupported_format_loud_refusal_and_os_reserved_filenames() {
    // 1. Valid TIFF encoded by `image` crate -> re-synthesizes cleanly to sterile PNG
    let mut tiff_buf = std::io::Cursor::new(Vec::new());
    image::DynamicImage::new_rgb8(8, 8)
        .write_to(&mut tiff_buf, image::ImageFormat::Tiff)
        .expect("encode tiff");
    let (_, tiff_res) = scrub_file(&tiff_buf.into_inner(), ScrubOptions::default()).expect("scrub tiff");
    assert_eq!(tiff_res.output_format, FileFormat::Png);
    assert!(tiff_res.verified_clean);

    // 2. Unsupported formats (HEIC, GIF, OGG, WebM) fail loudly with explicit refusal message
    for (sample, needle) in [
        (b"\x00\x00\x00\x18ftypheic\x00\x00\x00\x00".as_slice(), "HEIC"),
        (b"GIF89a\x01\x00\x01\x00".as_slice(), "GIF"),
        (b"OggS\x00\x02\x00\x00".as_slice(), "OGG"),
        (b"\x1A\x45\xDF\xA3\x93\x42\x82\x88".as_slice(), "WebM"),
    ] {
        match inspect_file(sample) {
            Err(BleachError::UnsupportedFormatDetail(msg)) => {
                assert!(msg.contains(needle), "expected {needle} in '{msg}'");
            }
            other => panic!("expected UnsupportedFormatDetail for {needle}, got {other:?}"),
        }
    }

    // 3. OS-reserved Windows device names neutralized
    assert_eq!(sanitize_filename("CON.jpg", "jpg"), "file-bleach.jpg");
    assert_eq!(sanitize_filename("nul.pdf", "pdf"), "file-bleach.pdf");
    assert_eq!(sanitize_filename("COM1.png", "png"), "file-bleach.png");
    assert_eq!(sanitize_filename("LPT9.docx", "docx"), "file-bleach.docx");
}

fn build_raw_zip(entries: &[(&str, u16, &[u8], u32, u32)]) -> Vec<u8> {
    // entries: (name, method, payload_bytes, declared_uncomp_size, crc32)
    let mut out = Vec::new();
    let mut cd = Vec::new();
    for &(name, method, payload, uncomp_size, crc) in entries {
        let local_off = out.len() as u32;
        let nb = name.as_bytes();
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0x0021u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&uncomp_size.to_le_bytes());
        out.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(nb);
        out.extend_from_slice(payload);

        cd.extend_from_slice(b"PK\x01\x02");
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&method.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0x0021u16.to_le_bytes());
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        cd.extend_from_slice(&uncomp_size.to_le_bytes());
        cd.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&local_off.to_le_bytes());
        cd.extend_from_slice(nb);
    }
    let cd_off = out.len() as u32;
    let cd_size = cd.len() as u32;
    let count = entries.len() as u16;
    out.extend_from_slice(&cd);
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn raw_deflate(data: &[u8]) -> Vec<u8> {
    let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), Compression::best());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

fn test_crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

#[test]
fn docx_zip_bomb_entry_hits_per_entry_cap() {
    // Craft a lying-header DOCX whose deflate stream actually expands to ~64 MiB of zeros
    let ct = b"<Types/>";
    let doc = b"<w:document><w:body><w:p><w:r><w:t>ok</w:t></w:r></w:p></w:body></w:document>";
    let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), Compression::best());
    let zero_chunk = [0u8; 64 * 1024];
    for _ in 0..1024 {
        enc.write_all(&zero_chunk).unwrap();
    }
    let bomb_deflate = enc.finish().unwrap();

    // Lie in header (declare 128 bytes uncompressed) so DecompressBudget::read_strict catches actual inflate!
    let docx = build_raw_zip(&[
        ("[Content_Types].xml", 0, ct, ct.len() as u32, test_crc32(ct)),
        ("word/document.xml", 0, doc, doc.len() as u32, test_crc32(doc)),
        ("word/media/bomb.bin", 8, &bomb_deflate, 128, 0),
    ]);

    let start = std::time::Instant::now();
    let res = inspect_file(&docx);
    assert!(
        start.elapsed().as_millis() < 2000,
        "zip bomb must fail fast (<2s), took {:?}",
        start.elapsed()
    );
    assert!(
        matches!(res, Err(BleachError::DecompressionLimit { .. })),
        "expected BleachError::DecompressionLimit, got {res:?}"
    );
}

#[test]
fn docx_many_entries_hits_entry_count_cap() {
    let ct = b"<Types/>";
    let doc = b"<w:document/>";
    let names: Vec<String> = (0..4_998).map(|i| format!("word/e{i:04}.txt")).collect();
    let mut entries: Vec<(&str, u16, &[u8], u32, u32)> = Vec::with_capacity(5_000);
    entries.push(("[Content_Types].xml", 0, ct, ct.len() as u32, test_crc32(ct)));
    entries.push(("word/document.xml", 0, doc, doc.len() as u32, test_crc32(doc)));
    for name in &names {
        entries.push((name.as_str(), 0, b"x", 1, test_crc32(b"x")));
    }
    let docx = build_raw_zip(&entries);
    let res = inspect_file(&docx);
    assert!(
        matches!(res, Err(BleachError::ZipEntryLimit { actual: 5000, .. })),
        "expected ZipEntryLimit, got {res:?}"
    );
}

#[test]
fn docx_cumulative_budget_shared_with_other_parsers() {
    let ct = b"<Types/>";
    let doc = b"<w:document><w:body><w:p><w:r><w:t>ok</w:t></w:r></w:p></w:body></w:document>";
    // Build 4 entries of ~1.95 MiB each = ~7.8 MiB cumulative (< 8 MiB global cap) -> MUST PASS
    let chunk_ok = vec![b'A'; 1_950 * 1024];
    let z_ok = raw_deflate(&chunk_ok);
    let crc_ok = test_crc32(&chunk_ok);
    let docx_ok = build_raw_zip(&[
        ("[Content_Types].xml", 0, ct, ct.len() as u32, test_crc32(ct)),
        ("word/document.xml", 0, doc, doc.len() as u32, test_crc32(doc)),
        ("word/p1.txt", 8, &z_ok, chunk_ok.len() as u32, crc_ok),
        ("word/p2.txt", 8, &z_ok, chunk_ok.len() as u32, crc_ok),
        ("word/p3.txt", 8, &z_ok, chunk_ok.len() as u32, crc_ok),
        ("word/p4.txt", 8, &z_ok, chunk_ok.len() as u32, crc_ok),
    ]);
    assert!(
        inspect_file(&docx_ok).is_ok(),
        "7.8 MiB cumulative DOCX should pass under 8 MiB budget"
    );

    // Bump to 5 entries = ~9.75 MiB (> 8 MiB global cap) -> MUST FAIL with DecompressionLimit
    let docx_over = build_raw_zip(&[
        ("[Content_Types].xml", 0, ct, ct.len() as u32, test_crc32(ct)),
        ("word/document.xml", 0, doc, doc.len() as u32, test_crc32(doc)),
        ("word/p1.txt", 8, &z_ok, chunk_ok.len() as u32, crc_ok),
        ("word/p2.txt", 8, &z_ok, chunk_ok.len() as u32, crc_ok),
        ("word/p3.txt", 8, &z_ok, chunk_ok.len() as u32, crc_ok),
        ("word/p4.txt", 8, &z_ok, chunk_ok.len() as u32, crc_ok),
        ("word/p5.txt", 8, &z_ok, chunk_ok.len() as u32, crc_ok),
    ]);
    assert!(
        matches!(inspect_file(&docx_over), Err(BleachError::DecompressionLimit { .. })),
        "cumulative >8 MiB DOCX must hit global DecompressionLimit"
    );

    // Confirm budget resets cleanly on subsequent invocation!
    assert!(inspect_file(&docx_ok).is_ok(), "budget must reset per call");
}

#[test]
fn docx_billion_laughs_entity_storm_is_safe() {
    let ct = b"<Types/>";
    let doc = concat!(
        r#"<?xml version="1.0"?>"#,
        r#"<!DOCTYPE lolz ["#,
        r#"<!ENTITY lol "lol">"#,
        r#"<!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">"#,
        r#"<!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">"#,
        r#"<!ENTITY lol4 "&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;">"#,
        r#"<!ENTITY lol5 "&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;">"#,
        r#"<!ENTITY lol6 "&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;">"#,
        r#"<!ENTITY lol7 "&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;">"#,
        r#"<!ENTITY lol8 "&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;">"#,
        r#"<!ENTITY lol9 "&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;">"#,
        r#"]>"#,
        r#"<w:document><w:body><w:p><w:del><w:r><w:delText>&lol9;</w:delText></w:r></w:del><w:r><w:t>Safe body</w:t></w:r></w:p></w:body></w:document>"#,
    )
    .as_bytes();
    let docx = build_raw_zip(&[
        ("[Content_Types].xml", 0, ct, ct.len() as u32, test_crc32(ct)),
        ("word/document.xml", 0, doc, doc.len() as u32, test_crc32(doc)),
    ]);

    let start = std::time::Instant::now();
    let rep = inspect_file(&docx).expect("inspect billion laughs docx");
    assert!(start.elapsed().as_millis() < 2000);
    assert!(rep.findings.iter().any(|f| f.title.contains("DOCTYPE")));
    assert!(
        rep.decoded_payloads
            .iter()
            .any(|p| p.decoded_text == "&lol9;"),
        "entity must remain literal unexpanded &lol9;, got {:?}",
        rep.decoded_payloads
    );
    let (_, res) = scrub_file(&docx, ScrubOptions::default()).expect("scrub billion laughs docx");
    assert!(res.verified_clean);
}

#[test]
fn docx_external_entity_reference_does_not_fetch() {
    let ct = b"<Types/>";
    let doc = concat!(
        r#"<?xml version="1.0"?>"#,
        r#"<!DOCTYPE foo ["#,
        r#"<!ENTITY xxe1 SYSTEM "http://127.0.0.1:9/exfil">"#,
        r#"<!ENTITY xxe2 SYSTEM "file:///etc/passwd">"#,
        r#"]>"#,
        r#"<w:document><w:body><w:p><w:del><w:r><w:delText>&xxe1; &xxe2;</w:delText></w:r></w:del></w:p></w:body></w:document>"#,
    )
    .as_bytes();
    let docx = build_raw_zip(&[
        ("[Content_Types].xml", 0, ct, ct.len() as u32, test_crc32(ct)),
        ("word/document.xml", 0, doc, doc.len() as u32, test_crc32(doc)),
    ]);

    let rep = inspect_file(&docx).expect("inspect xxe docx");
    assert!(
        rep.decoded_payloads
            .iter()
            .any(|p| p.decoded_text.contains("&xxe1;") && p.decoded_text.contains("&xxe2;"))
    );
    let (_, res) = scrub_file(&docx, ScrubOptions::default()).expect("scrub xxe docx");
    assert!(res.verified_clean);
}

#[test]
fn vba_bin_with_cyclic_directory_chain_terminates() {
    let ct = b"<Types/>";
    let doc = b"<w:document><w:body><w:p><w:r><w:t>Macro doc</w:t></w:r></w:p></w:body></w:document>";
    // Fake CFB header (D0 CF 11 E0 A1 B1 1A E1) with self-referencing FAT cycle bytes + ASCII macro run
    let mut vba = vec![0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
    vba.extend_from_slice(&[0x00u8; 40]);
    for _ in 0..16 {
        vba.extend_from_slice(&0u32.to_le_bytes()); // self-referencing sector 0 cycle
    }
    vba.extend_from_slice(b"Sub AutoOpen_LeakBeacon() Shell(\"cmd\") End Sub");

    let docx = build_raw_zip(&[
        ("[Content_Types].xml", 0, ct, ct.len() as u32, test_crc32(ct)),
        ("word/document.xml", 0, doc, doc.len() as u32, test_crc32(doc)),
        ("word/vbaProject.bin", 0, &vba, vba.len() as u32, test_crc32(&vba)),
    ]);

    let start = std::time::Instant::now();
    let rep = inspect_file(&docx).expect("inspect cyclic vba docx");
    assert!(start.elapsed().as_millis() < 500);
    let vba_finding = rep
        .findings
        .iter()
        .find(|f| f.title.contains("VBA"))
        .expect("VBA finding required");
    assert!(vba_finding.detail.contains("AutoOpen_LeakBeacon"));
    assert!(vba_finding.detail.contains("not CFB-parsed"));

    let (sterile, res) = scrub_file(&docx, ScrubOptions::default()).expect("scrub vba docx");
    assert!(res.verified_clean);
    assert!(!sterile.windows(14).any(|w| w == b"vbaProject.bin"));
    assert!(!sterile.windows(19).any(|w| w == b"AutoOpen_LeakBeacon"));
}

#[test]
fn receipt_v2_sign_verify_and_tamper_detection() {
    let raw = generate_demo_image();
    let (_, res) = scrub_file(&raw, ScrubOptions::default()).expect("scrub demo image");
    assert_eq!(res.receipt.payload.schema, "bleach.receipt.v2");
    assert_eq!(res.receipt.signature.alg, "Ed25519");
    assert_eq!(res.receipt.signature.key_mode, "ephemeral");
    assert!(!res.receipt.payload.build_commit.is_empty());

    let receipt_json = serde_json::to_string_pretty(&res.receipt).expect("serialize receipt");
    let ok = verify_receipt_json(&receipt_json, None);
    assert!(ok.valid, "ephemeral receipt must verify: {:?}", ok);

    // Pinned public key match succeeds, wrong pinned key fails
    assert!(verify_receipt_json(&receipt_json, Some(&res.receipt.signature.public_key_b64)).valid);
    assert!(!verify_receipt_json(&receipt_json, Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")).valid);

    // Tamper 1 byte of output_sha256 -> verify MUST fail
    let mut tampered = res.receipt.clone();
    let mut sha = tampered.payload.output_sha256.clone();
    let flipped = if sha.starts_with('0') { '1' } else { '0' };
    sha.replace_range(0..1, &flipped.to_string());
    tampered.payload.output_sha256 = sha;
    let tampered_json = serde_json::to_string_pretty(&tampered).expect("serialize tampered");
    let bad = verify_receipt_json(&tampered_json, None);
    assert!(!bad.valid, "tampered output_sha256 must fail signature verification");
    assert!(bad.reason.contains("Ed25519 signature mismatch"));
}

#[test]
fn receipt_v2_canonicalization_stability_and_configured_key() {
    let raw = generate_demo_docx();
    let seed = [0x42u8; 32];
    let (_, res1) = scrub_file_with_key(
        &raw,
        ScrubOptions {
            uniform_encoder: true,
            ..ScrubOptions::default()
        },
        Some(seed),
        None,
    )
    .expect("scrub 1");
    let (_, res2) = scrub_file_with_key(
        &raw,
        ScrubOptions {
            uniform_encoder: true,
            ..ScrubOptions::default()
        },
        Some(seed),
        None,
    )
    .expect("scrub 2");

    let c1 = canonical_payload_bytes(&res1.receipt.payload).expect("canon 1");
    let c2 = canonical_payload_bytes(&res2.receipt.payload).expect("canon 2");
    assert_eq!(c1, c2, "canonical payload bytes must be 100% deterministic");
    assert_eq!(res1.receipt.signature.key_mode, "configured");
    assert_eq!(res1.receipt.signature.sig, res2.receipt.signature.sig);

    let m1 = compute_batch_manifest_sha256(std::slice::from_ref(&res1.receipt)).expect("manifest 1");
    let m2 = compute_batch_manifest_sha256(std::slice::from_ref(&res2.receipt)).expect("manifest 2");
    assert_eq!(m1, m2);
    assert_eq!(m1.len(), 64);
}

#[test]
fn pdf_indirect_length_nested_endstream_counts_correctly() {
    // 2-revision PDF where revision 2 contains a stream with indirect `/Length 6 0 R`
    // and literal `endstream\n%%EOF\n` embedded inside the stream payload!
    let inner_payload = b"prefix endstream\n%%EOF\n%%EOF\n suffix";
    let mut pdf = Vec::new();
    pdf.extend_from_slice(
        b"%PDF-1.7\n\
1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n\
3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>\nendobj\n\
xref\n0 4\n0000000000 65535 f \n0000000009 00000 n \n0000000058 00000 n \n0000000115 00000 n \n\
trailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n180\n%%EOF\n",
    );
    // Revision 2: object 5 has indirect /Length 6 0 R, object 6 holds the exact byte length
    pdf.extend_from_slice(b"5 0 obj\n<< /Length 6 0 R >>\nstream\n");
    pdf.extend_from_slice(inner_payload);
    pdf.extend_from_slice(b"\nendstream\nendobj\n");
    pdf.extend_from_slice(format!("6 0 obj\n{}\nendobj\n", inner_payload.len()).as_bytes());
    pdf.extend_from_slice(b"trailer\n<< /Size 7 /Root 1 0 R >>\nstartxref\n320\n%%EOF\n");

    let rep = inspect_file(&pdf).expect("inspect indirect-length PDF");
    let rev = rep
        .findings
        .iter()
        .find(|f| f.title.contains("Incremental Revision"))
        .expect("must report exactly 2 revisions");
    assert!(
        rev.detail.contains("2 stacked revisions"),
        "indirect /Length must skip embedded endstream+%%EOF and report exactly 2 revisions, got: {}",
        rev.detail
    );
}

#[test]
fn pdf_stream_suffix_false_positive_does_not_hang() {
    let mut pdf = Vec::new();
    pdf.extend_from_slice(
        b"%PDF-1.7\n\
1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n\
3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>\nendobj\n\
4 0 obj\n<< /Length 999999 >>\nstream\nendstream\nendstream\nstream\nendstream\ntrailing data\nendobj\n\
trailer\n<< /Size 5 /Root 1 0 R >>\nstartxref\n0\n%%EOF\n",
    );
    let start = std::time::Instant::now();
    let r1 = inspect_file(&pdf).expect("inspect suffix stress pdf 1");
    let r2 = inspect_file(&pdf).expect("inspect suffix stress pdf 2");
    assert!(start.elapsed().as_millis() < 500);
    assert_eq!(r1.findings.len(), r2.findings.len());
}

#[test]
fn pdf_malformed_nesting_reports_note_and_single_revision_rebuild() {
    // Stream with declared /Length pointing past EOF and NO endstream -> triggers malformed nesting note
    let pdf = b"%PDF-1.7\n\
1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n\
3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>\nendobj\n\
4 0 obj\n<< /Length 50000 >>\nstream\nunterminated binary data %%EOF\n";

    let rep = inspect_file(pdf).expect("inspect malformed nesting pdf");
    assert!(
        rep.findings.iter().any(|f| f.detail.contains("malformed stream nesting")),
        "expected malformed nesting note, got {:?}",
        rep.findings
    );

    let (sterile, res) = scrub_file(pdf, ScrubOptions::default()).expect("scrub malformed nesting pdf");
    assert!(res.verified_clean, "scrubbed PDF must still verify clean");
    let eof_count = sterile.windows(5).filter(|w| *w == b"%%EOF").count();
    assert_eq!(eof_count, 1, "rebuilt PDF must collapse to exactly 1 %%EOF");
}

#[test]
fn pdf_truncated_incomplete_page_tree_refuses_scrub() {
    // Regression: a PDF truncated mid-page-object (catalog + /Pages survive, the
    // /Page object is cut off, no trailer/%%EOF) used to scrub with exit success
    // and verified_clean, exporting a malformed document whose /Kids referenced
    // a missing object. Scrub must now fail closed and export nothing.
    let truncated = b"%PDF-1.4\n\
1 0 obj\n<< /Type /Catalog /Pages 2 0 R /OpenAction 6 0 R >>\nendobj\n\
2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n\
3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Conte";
    let rep = inspect_file(truncated).expect("inspect truncated pdf");
    assert!(
        rep.findings
            .iter()
            .any(|f| f.title.contains("Incomplete or Unsupported Page Tree") && !f.removable),
        "inspect must flag the incomplete page tree, got {:?}",
        rep.findings
    );
    let err = scrub_file(truncated, ScrubOptions::default())
        .expect_err("truncated PDF must refuse scrub");
    assert!(
        err.to_string()
            .contains("incomplete or unsupported page tree"),
        "unexpected error: {err}"
    );

    // Same dangling /Kids reference with a trailer present must also refuse:
    // the refusal is about the missing page object, not the missing %%EOF.
    let dangling = b"%PDF-1.4\n\
1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n\
trailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n0\n%%EOF\n";
    assert!(
        scrub_file(dangling, ScrubOptions::default()).is_err(),
        "dangling /Kids reference must refuse scrub"
    );

    // Header-only and empty page tree inputs must not fabricate a document.
    assert!(scrub_file(b"%PDF-1.4\n", ScrubOptions::default()).is_err());
    let no_pages = b"%PDF-1.4\n\
1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n\
trailer\n<< /Size 3 /Root 1 0 R >>\nstartxref\n0\n%%EOF\n";
    assert!(
        scrub_file(no_pages, ScrubOptions::default()).is_err(),
        "zero-page PDF must refuse scrub"
    );

    // Inline page dictionaries in /Kids are legal PDF but unsupported by the
    // rebuild; refuse with an error naming that structure, not a false cycle.
    let inline_kid = b"%PDF-1.4\n\
1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
2 0 obj\n<< /Type /Pages /Kids [<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>] /Count 1 >>\nendobj\n\
trailer\n<< /Size 3 /Root 1 0 R >>\nstartxref\n0\n%%EOF\n";
    let err = scrub_file(inline_kid, ScrubOptions::default())
        .expect_err("inline /Kids page dictionary must refuse scrub");
    assert!(
        err.to_string().contains("inline page dictionaries"),
        "unexpected error: {err}"
    );

    // An inline /Pages dictionary in the catalog likewise refuses instead of
    // rebuilding to a malformed catalog.
    let inline_pages = b"%PDF-1.4\n\
1 0 obj\n<< /Type /Catalog /Pages << /Type /Pages /Kids [3 0 R] /Count 1 >> >>\nendobj\n\
3 0 obj\n<< /Type /Page /Parent 1 0 R /MediaBox [0 0 612 792] >>\nendobj\n\
trailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n0\n%%EOF\n";
    let err = scrub_file(inline_pages, ScrubOptions::default())
        .expect_err("inline /Pages dictionary must refuse scrub");
    assert!(
        err.to_string().contains("inline /Pages dictionary"),
        "unexpected error: {err}"
    );

    // A complete page tree still scrubs clean with visible text intact.
    let valid = b"%PDF-1.4\n\
1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n\
3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>\nendobj\n\
4 0 obj\n<< /Length 41 >>\nstream\nBT /F1 12 Tf (Hello sterile world) Tj ET\nendstream\nendobj\n\
trailer\n<< /Size 5 /Root 1 0 R >>\nstartxref\n0\n%%EOF\n";
    let (sterile, res) = scrub_file(valid, ScrubOptions::default()).expect("scrub valid pdf");
    assert!(res.verified_clean);
    assert_eq!(sterile.windows(5).filter(|w| *w == b"%%EOF").count(), 1);
    assert!(sterile.windows(5).any(|w| w == b"Hello"));
}

#[test]
fn jpeg_quality_spread_widened_and_uniform_encoder_override() {
    let raw = generate_demo_image();
    let mut qualities = std::collections::BTreeSet::new();
    for _ in 0..50 {
        let (_, res) = scrub_file(
            &raw,
            ScrubOptions {
                prefer_jpeg: true,
                uniform_encoder: false,
                ..ScrubOptions::default()
            },
        )
        .expect("randomized jpeg scrub");
        let q_note = res
            .notes
            .iter()
            .find(|n| n.contains("CSPRNG-jittered quality ("))
            .expect("JPEG quality note required");
        let q_str = q_note
            .split("CSPRNG-jittered quality (")
            .nth(1)
            .unwrap()
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect::<String>();
        let q: u8 = q_str.parse().expect("parse quality");
        assert!((85..=97).contains(&q), "quality {q} out of 85..=97 range");
        qualities.insert(q);
    }
    assert!(
        qualities.len() >= 5,
        "expected >= 5 distinct JPEG qualities across 50 runs, got {:?}",
        qualities
    );

    // Uniform encoder override must always emit Q=92
    for _ in 0..5 {
        let (_, res) = scrub_file(
            &raw,
            ScrubOptions {
                prefer_jpeg: true,
                uniform_encoder: true,
                ..ScrubOptions::default()
            },
        )
        .expect("uniform jpeg scrub");
        assert!(
            res.notes.iter().any(|n| n.contains("deterministic quality (92)")),
            "expected deterministic quality (92) note, got {:?}",
            res.notes
        );
    }
}

#[test]
fn libfuzzer_discovered_regressions_are_fixed() {
    // 1. XMP summary with multi-byte UTF-8 replacement chars crossing byte offset 140 must never panic
    let mut xmp_jpg = vec![0xFF, 0xD8, 0xFF, 0xE1];
    let mut xmp_payload = b"http://ns.adobe.com/xap/1.0/\0<x:xmpmeta><dc:creator>".to_vec();
    xmp_payload.extend(std::iter::repeat_n(0xFFu8, 220));
    xmp_payload.extend_from_slice(b"</dc:creator></x:xmpmeta>");
    let seg_len = (xmp_payload.len() + 2) as u16;
    xmp_jpg.extend_from_slice(&seg_len.to_be_bytes());
    xmp_jpg.extend_from_slice(&xmp_payload);
    xmp_jpg.extend_from_slice(&[0xFF, 0xD9]);
    let _ = inspect_file(&xmp_jpg);

    // 2. MP3 with `Info` before Xing/Info side-info offset must be consistent between inspect & scrub
    let mp3_bytes: Vec<u8> = vec![
        0xff, 0xff, 0xff, 0xff, 0x49, 0x6e, 0x66, 0x6f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x4b, 0xff, 0x50, 0xeb, 0x80, 0xcc, 0x1e,
        0x5b, 0x06, 0x32, 0x18, 0x63, 0x08, 0xf4, 0xfb, 0xb8, 0xff, 0x4b, 0xff, 0x50, 0xeb, 0x80,
        0xcc, 0x1e, 0x5b, 0x06, 0x32, 0x18, 0x63, 0x08, 0xf4, 0xfb, 0xb8, 0xeb,
    ];
    if let Ok((_, res)) = scrub_file(&mp3_bytes, ScrubOptions::default()) {
        assert_eq!(res.surviving_findings, 0);
    }

    // 3. Text dominance-flip & invisible-bridge idempotency (`rе~~\0е~\0` and `a\u{200B}е`)
    for sample in ["r\u{0435}~~\0\u{0435}~\0", "a\u{200B}\u{0435}", "a\0\u{0435}"] {
        let pass1 = inspect_and_scrub_text(sample).expect("pass 1");
        let pass2 = inspect_and_scrub_text(&pass1.sterile_text).expect("pass 2");
        assert_eq!(
            pass2.stats.total_artifacts, 0,
            "sterile text must be strictly idempotent for {sample:?}, got {:?}",
            pass2.findings
        );
    }

    // 4. PDF nuclear flatten must hex-encode text so extracted `/Annots` / `/JS` text cannot re-trigger inspect_pdf
    let pdf_with_keyword_text = b"%PDF-1.4\n\
1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n\
3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>\nendobj\n\
4 0 obj\n<< /Length 42 >>\nstream\nBT (/Annots /JavaScript /URI %%EOF) Tj ET\nendstream\nendobj\n\
trailer\n<< /Size 5 /Root 1 0 R >>\nstartxref\n0\n%%EOF\n";
    let (_, pdf_res) = scrub_file(
        pdf_with_keyword_text,
        ScrubOptions {
            pdf_nuclear_flatten: true,
            ..ScrubOptions::default()
        },
    )
    .expect("nuclear flatten keyword pdf");
    assert_eq!(pdf_res.surviving_findings, 0);
    assert!(pdf_res.verified_clean);
}

#[test]
fn provenance_distinguishes_scripted_vs_organic_ooxml_docx() {
    // 1. Scripted minimal python-docx DOCX: 1980-01-01 timestamps, TotalTime=0, created==modified, 0 rsids, minimal skeleton
    let ct = b"<Types/>";
    let core_script = br#"<cp:coreProperties><dcterms:created>2026-12-14T10:00:00Z</dcterms:created><dcterms:modified>2026-12-14T10:00:00Z</dcterms:modified><cp:revision>1</cp:revision></cp:coreProperties>"#;
    let app_script = br#"<Properties><Application>python-docx 1.1</Application><TotalTime>0</TotalTime></Properties>"#;
    let doc_script = b"<w:document><w:body><w:p><w:r><w:t>Auto-generated report</w:t></w:r></w:p></w:body></w:document>";
    let scripted_docx = build_raw_zip(&[
        ("[Content_Types].xml", 0, ct, ct.len() as u32, test_crc32(ct)),
        ("docProps/core.xml", 0, core_script, core_script.len() as u32, test_crc32(core_script)),
        ("docProps/app.xml", 0, app_script, app_script.len() as u32, test_crc32(app_script)),
        ("word/document.xml", 0, doc_script, doc_script.len() as u32, test_crc32(doc_script)),
    ]);
    let s_rep = inspect_file(&scripted_docx).expect("inspect scripted docx");
    let s_prov = s_rep.provenance.expect("provenance required");
    assert_eq!(s_prov.classification, ProvenanceClass::ProgrammaticOrScrubbed);
    assert!(s_prov.automation_score >= 85, "expected high automation score, got {}", s_prov.automation_score);
    assert!(s_prov.signals.iter().any(|s| s.id == "ooxml.scripted_generator_app"));
    assert!(s_prov.signals.iter().any(|s| s.id == "ooxml.zero_rsid_entropy"));

    // 2. Organic multi-session Word DOCX: full GUI boilerplate, TotalTime=42, revision=9, 5 distinct w:rsidR IDs
    let core_org = br#"<cp:coreProperties><dcterms:created>2026-11-01T09:00:00Z</dcterms:created><dcterms:modified>2026-12-14T18:30:00Z</dcterms:modified><cp:revision>9</cp:revision></cp:coreProperties>"#;
    let app_org = br#"<Properties><Application>Microsoft Office Word</Application><TotalTime>42</TotalTime></Properties>"#;
    let doc_org = br#"<w:document><w:body>
        <w:p w:rsidR="00A1B2C3"><w:r><w:t>Draft one</w:t></w:r></w:p>
        <w:p w:rsidR="00D4E5F6"><w:r><w:t>Edited later</w:t></w:r></w:p>
        <w:p w:rsidR="00112233"><w:r><w:t>Third session</w:t></w:r></w:p>
        <w:p w:rsidR="00445566"><w:r><w:t>Fourth session</w:t></w:r></w:p>
        <w:p w:rsidR="00778899"><w:r><w:t>Final review</w:t></w:r></w:p>
    </w:body></w:document>"#;
    let organic_docx = build_raw_zip(&[
        ("[Content_Types].xml", 0, ct, ct.len() as u32, test_crc32(ct)),
        ("docProps/core.xml", 0, core_org, core_org.len() as u32, test_crc32(core_org)),
        ("docProps/app.xml", 0, app_org, app_org.len() as u32, test_crc32(app_org)),
        ("word/document.xml", 0, doc_org, doc_org.len() as u32, test_crc32(doc_org)),
        ("word/styles.xml", 0, b"<w:styles/>", 11, test_crc32(b"<w:styles/>")),
        ("word/fontTable.xml", 0, b"<w:fonts/>", 10, test_crc32(b"<w:fonts/>")),
        ("word/settings.xml", 0, b"<w:settings/>", 13, test_crc32(b"<w:settings/>")),
        ("word/theme/theme1.xml", 0, b"<a:theme/>", 10, test_crc32(b"<a:theme/>")),
    ]);
    let o_rep = inspect_file(&organic_docx).expect("inspect organic docx");
    let o_prov = o_rep.provenance.expect("provenance required");
    assert!(
        o_prov.automation_score < s_prov.automation_score,
        "organic docx ({}) must score lower than scripted docx ({})",
        o_prov.automation_score,
        s_prov.automation_score
    );
    assert!(o_prov.signals.iter().any(|s| s.id == "ooxml.multi_session_rsid"));
    assert!(o_prov.signals.iter().any(|s| s.id == "ooxml.full_office_boilerplate"));
}

#[test]
fn provenance_distinguishes_scripted_pdf_and_ai_png_and_wav_dsp() {
    // 1. Scripted ReportLab single-revision sequential PDF
    let scripted_pdf = b"%PDF-1.4\n\
1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n\
3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>\nendobj\n\
4 0 obj\n<< /Producer (ReportLab PDF Library 4.2) /CreationDate (D:20261214100000Z) /ModDate (D:20261214100000Z) >>\nendobj\n\
xref\n0 5\n0000000000 65535 f \n0000000009 00000 n \n0000000058 00000 n \n0000000115 00000 n \n0000000180 00000 n \n\
trailer\n<< /Size 5 /Root 1 0 R /Info 4 0 R >>\nstartxref\n300\n%%EOF\n";
    let pdf_rep = inspect_file(scripted_pdf).expect("inspect scripted pdf");
    let pdf_prov = pdf_rep.provenance.expect("pdf provenance");
    assert_eq!(pdf_prov.classification, ProvenanceClass::ProgrammaticOrScrubbed);
    assert!(pdf_prov.signals.iter().any(|s| s.id == "pdf.monotonic_xref_zero_free"));
    assert!(pdf_prov.signals.iter().any(|s| s.id == "pdf.scripted_producer"));

    // 2. AI PNG with ComfyUI/Stable Diffusion `parameters` tEXt chunk + 512x512 grid
    let pixels = vec![128u8; 512 * 512 * 3];
    let mut base_png = Vec::new();
    PngEncoder::new(&mut base_png)
        .write_image(&pixels, 512, 512, ColorType::Rgb8.into())
        .expect("encode 512x512 png");
    let mut ai_png = Vec::new();
    ai_png.extend_from_slice(&base_png[..33]);
    let kw = b"parameters\0a neon cybernetic owl, Steps: 30, Sampler: DPM++ 2M, ComfyUI";
    ai_png.extend_from_slice(&(kw.len() as u32).to_be_bytes());
    ai_png.extend_from_slice(b"tEXt");
    ai_png.extend_from_slice(kw);
    ai_png.extend_from_slice(&0u32.to_be_bytes());
    ai_png.extend_from_slice(&base_png[33..]);

    let png_rep = inspect_file(&ai_png).expect("inspect ai png");
    let png_prov = png_rep.provenance.expect("png provenance");
    assert_eq!(png_prov.classification, ProvenanceClass::SyntheticConfirmed);
    assert!(png_prov.signals.iter().any(|s| s.id == "img.ai_generator_metadata"));
    assert!(png_prov.signals.iter().any(|s| s.id == "img.power64_dimensions"));

    // 3. Synthetic 48 kHz WAV: exact 1.000s (48,000 samples), digital-zero silence gap, pure 1 kHz tone (brickwall >12 kHz)
    let sr = 48_000u32;
    let total_samples = sr as usize;
    let mut pcm = Vec::with_capacity(total_samples * 2);
    for i in 0..total_samples {
        let s: i16 = if (20_000..22_000).contains(&i) {
            0 // 2000-sample bit-exact digital zero silence gap
        } else {
            ((2.0 * std::f64::consts::PI * 1000.0 * i as f64 / sr as f64).sin() * 16000.0) as i16
        };
        pcm.extend_from_slice(&s.to_le_bytes());
    }
    let data_len = pcm.len() as u32;
    let riff_len = 4 + 24 + 8 + data_len;
    let mut wav = Vec::with_capacity(riff_len as usize + 8);
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&riff_len.to_le_bytes());
    wav.extend_from_slice(b"WAVE");
    wav.extend_from_slice(b"fmt ");
    wav.extend_from_slice(&16u32.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes()); // PCM
    wav.extend_from_slice(&1u16.to_le_bytes()); // mono
    wav.extend_from_slice(&sr.to_le_bytes());
    wav.extend_from_slice(&(sr * 2).to_le_bytes());
    wav.extend_from_slice(&2u16.to_le_bytes());
    wav.extend_from_slice(&16u16.to_le_bytes());
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&data_len.to_le_bytes());
    wav.extend_from_slice(&pcm);

    let wav_rep = inspect_file(&wav).expect("inspect synthetic wav");
    let wav_prov = wav_rep.provenance.expect("wav provenance");
    assert_eq!(wav_prov.classification, ProvenanceClass::ProgrammaticOrScrubbed);
    assert!(wav_prov.signals.iter().any(|s| s.id == "aud.exact_integer_duration"));
    assert!(wav_prov.signals.iter().any(|s| s.id == "aud.digital_zero_silence"));
    assert!(wav_prov.signals.iter().any(|s| s.id == "aud.spectral_brickwall"));
}

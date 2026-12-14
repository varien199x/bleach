use bleach_core::demo::{
    generate_demo_audio, generate_demo_docx, generate_demo_image, generate_demo_pdf,
    generate_demo_text,
};
use bleach_core::text::{
    encode_unicode_tag_watermark, encode_zero_width_binary, inspect_and_scrub_text,
};
use bleach_core::{
    BleachError, FileFormat, ScrubOptions, inspect_file, sanitize_filename, scrub_file,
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
    assert_eq!(res.receipt.schema, "bleach.receipt.v1");
    assert!(res.receipt.verified_clean);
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

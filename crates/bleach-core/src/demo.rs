use crate::text::{encode_unicode_tag_watermark, encode_zero_width_binary};
use image::codecs::jpeg::JpegEncoder;
use image::{ColorType, ImageBuffer, Rgb};

/// Built-in booby-trapped text sample containing real hidden payloads + homoglyphs + BiDi + exotic whitespace.
pub fn generate_demo_text() -> String {
    let tag_watermark = encode_unicode_tag_watermark("LEAK-ID:ENG-4092");
    let zw_payload = encode_zero_width_binary("CANARY#77");

    // Deliberately plant Cyrillic homoglyphs: \u{0430}='a', \u{0435}='e', \u{043E}='o'
    // Plus NBSP (\u{00A0}), NNBSP (\u{202F}), and BiDi isolate/override markers.
    format!(
        "INTERNAL BRIEFING — Q4 Security{tag_watermark} Audit\n\n\
         All\u{00A0}engineering leads must r\u{0435}view the c\u{043E}nfidential{zw_payload} rollout \
         sch\u{0435}dule before Friday at 14:00\u{202F}UTC.\n\
         Attached artifact: \u{202A}release-manifest.pdf\u{202C} (do not forward externally)."
    )
}

fn push_ifd_entry(
    ifd: &mut Vec<u8>,
    extra: &mut Vec<u8>,
    extra_base_offset: usize,
    tag: u16,
    ty: u16,
    count: u32,
    value_bytes: &[u8],
) {
    ifd.extend_from_slice(&tag.to_le_bytes());
    ifd.extend_from_slice(&ty.to_le_bytes());
    ifd.extend_from_slice(&count.to_le_bytes());
    if value_bytes.len() <= 4 {
        let mut padded = [0u8; 4];
        padded[..value_bytes.len()].copy_from_slice(value_bytes);
        ifd.extend_from_slice(&padded);
    } else {
        let off = (extra_base_offset + extra.len()) as u32;
        ifd.extend_from_slice(&off.to_le_bytes());
        extra.extend_from_slice(value_bytes);
        if extra.len() % 2 == 1 {
            extra.push(0);
        }
    }
}

fn build_demo_exif_tiff() -> Vec<u8> {
    // Little-endian TIFF layout:
    // 0..8: TIFF header ("II", 42, IFD0 offset = 8)
    // IFD0: 7 entries (2 + 7*12 + 4 = 90 bytes -> ends at 98)
    // ExifIFD: 3 entries (2 + 3*12 + 4 = 42 bytes -> 98..140)
    // GPSIFD: 5 entries (2 + 5*12 + 4 = 66 bytes -> 140..206)
    // Extra values start at offset 206
    let ifd0_off = 8usize;
    let exif_off = ifd0_off + 2 + 7 * 12 + 4;
    let gps_off = exif_off + 2 + 3 * 12 + 4;
    let extra_base = gps_off + 2 + 5 * 12 + 4;

    let mut ifd0 = Vec::new();
    let mut exif_ifd = Vec::new();
    let mut gps_ifd = Vec::new();
    let mut extra = Vec::new();

    ifd0.extend_from_slice(&7u16.to_le_bytes());
    push_ifd_entry(&mut ifd0, &mut extra, extra_base, 0x010F, 2, 16, b"Leica Camera AG\0");
    push_ifd_entry(&mut ifd0, &mut extra, extra_base, 0x0110, 2, 6, b"Q3 43\0");
    push_ifd_entry(&mut ifd0, &mut extra, extra_base, 0x0112, 3, 1, &1u16.to_le_bytes());
    push_ifd_entry(&mut ifd0, &mut extra, extra_base, 0x0131, 2, 17, b"Capture One 16.4\0");
    push_ifd_entry(&mut ifd0, &mut extra, extra_base, 0x013B, 2, 12, b"Elena Vance\0");
    push_ifd_entry(&mut ifd0, &mut extra, extra_base, 0x8769, 4, 1, &(exif_off as u32).to_le_bytes());
    push_ifd_entry(&mut ifd0, &mut extra, extra_base, 0x8825, 4, 1, &(gps_off as u32).to_le_bytes());
    ifd0.extend_from_slice(&0u32.to_le_bytes());

    exif_ifd.extend_from_slice(&3u16.to_le_bytes());
    push_ifd_entry(&mut exif_ifd, &mut extra, extra_base, 0x9003, 2, 20, b"2026:12:14 09:42:11\0");
    push_ifd_entry(&mut exif_ifd, &mut extra, extra_base, 0xA431, 2, 13, b"SN-9482710-X\0");
    push_ifd_entry(&mut exif_ifd, &mut extra, extra_base, 0xA434, 2, 28, b"APO-Summicron 43mm f/2 ASPH\0");
    exif_ifd.extend_from_slice(&0u32.to_le_bytes());

    // GPS: 37° 46' 29.64" N, 122° 25' 9.84" W, alt 18.5m
    let mut lat_bytes = Vec::with_capacity(24);
    for (n, d) in [(37u32, 1u32), (46, 1), (2964, 100)] {
        lat_bytes.extend_from_slice(&n.to_le_bytes());
        lat_bytes.extend_from_slice(&d.to_le_bytes());
    }
    let mut lon_bytes = Vec::with_capacity(24);
    for (n, d) in [(122u32, 1u32), (25, 1), (984, 100)] {
        lon_bytes.extend_from_slice(&n.to_le_bytes());
        lon_bytes.extend_from_slice(&d.to_le_bytes());
    }
    let mut alt_bytes = Vec::with_capacity(8);
    alt_bytes.extend_from_slice(&185u32.to_le_bytes());
    alt_bytes.extend_from_slice(&10u32.to_le_bytes());

    gps_ifd.extend_from_slice(&5u16.to_le_bytes());
    push_ifd_entry(&mut gps_ifd, &mut extra, extra_base, 0x0001, 2, 2, b"N\0");
    push_ifd_entry(&mut gps_ifd, &mut extra, extra_base, 0x0002, 5, 3, &lat_bytes);
    push_ifd_entry(&mut gps_ifd, &mut extra, extra_base, 0x0003, 2, 2, b"W\0");
    push_ifd_entry(&mut gps_ifd, &mut extra, extra_base, 0x0004, 5, 3, &lon_bytes);
    push_ifd_entry(&mut gps_ifd, &mut extra, extra_base, 0x0006, 5, 1, &alt_bytes);
    gps_ifd.extend_from_slice(&0u32.to_le_bytes());

    let mut tiff = Vec::new();
    tiff.extend_from_slice(b"II");
    tiff.extend_from_slice(&42u16.to_le_bytes());
    tiff.extend_from_slice(&(ifd0_off as u32).to_le_bytes());
    tiff.extend_from_slice(&ifd0);
    tiff.extend_from_slice(&exif_ifd);
    tiff.extend_from_slice(&gps_ifd);
    tiff.extend_from_slice(&extra);
    tiff
}

fn push_jpeg_segment(out: &mut Vec<u8>, marker: u8, payload: &[u8]) {
    let seg_len = (payload.len() + 2) as u16;
    out.push(0xFF);
    out.push(marker);
    out.extend_from_slice(&seg_len.to_be_bytes());
    out.extend_from_slice(payload);
}

/// Generate a crisp procedural forensic test-card JPEG packed with EXIF GPS, camera serial,
/// XMP metadata, APP11 C2PA Content Credentials marker, COM comment, and post-EOI trailing payload.
pub fn generate_demo_image() -> Vec<u8> {
    let width = 360u32;
    let height = 220u32;
    let mut img: ImageBuffer<Rgb<u8>, Vec<u8>> = ImageBuffer::new(width, height);

    for (x, y, px) in img.enumerate_pixels_mut() {
        let fx = x as f32 / width as f32;
        let fy = y as f32 / height as f32;
        // Architectural Obsidian grid + calibrated geometric aperture target
        let mut r = (10.0 + fx * 18.0) as u8;
        let mut g = (14.0 + fy * 22.0) as u8;
        let mut b = (22.0 + (1.0 - fx) * 28.0) as u8;

        // Subtle grid lines every 36px
        if x % 36 == 0 || y % 36 == 0 {
            r = r.saturating_add(16);
            g = g.saturating_add(22);
            b = b.saturating_add(30);
        }
        // Center chiral crosshair + calibrated color bars
        let dx = (x as i32) - (width as i32 / 2);
        let dy = (y as i32) - (height as i32 / 2);
        let dist2 = dx * dx + dy * dy;
        if (3364..=3600).contains(&dist2)
            || (dx.abs() <= 1 && dy.abs() < 76)
            || (dy.abs() <= 1 && dx.abs() < 76)
        {
            r = 56;
            g = 189;
            b = 248;
        }
        // Corner registration brackets
        let in_border = ((14..=32).contains(&x)
            && (y == 14 || y == 15 || y == height - 15 || y == height - 16))
            || ((width - 33..=width - 15).contains(&x)
                && (y == 14 || y == 15 || y == height - 15 || y == height - 16))
            || ((x == 14 || x == 15 || x == width - 15 || x == width - 16)
                && (14..=32).contains(&y))
            || ((x == 14 || x == 15 || x == width - 15 || x == width - 16)
                && (height - 33..=height - 15).contains(&y));
        if in_border {
            r = 223;
            g = 231;
            b = 241;
        }
        // Bottom calibration swatch strip
        if (height - 34..=height - 22).contains(&y) && (44..width - 44).contains(&x) {
            let band = ((x - 44) * 5) / (width - 88);
            match band {
                0 => { r = 56; g = 189; b = 248; }
                1 => { r = 34; g = 211; b = 166; }
                2 => { r = 245; g = 166; b = 35; }
                3 => { r = 255; g = 77; b = 90; }
                _ => { r = 223; g = 231; b = 241; }
            }
        }
        *px = Rgb([r, g, b]);
    }

    let mut clean_jpeg = Vec::new();
    {
        let mut enc = JpegEncoder::new_with_quality(&mut clean_jpeg, 90);
        let _ = enc.encode(img.as_raw(), width, height, ColorType::Rgb8.into());
    }

    // Splice forensic tracking segments immediately after SOI (FF D8)
    let mut out = Vec::with_capacity(clean_jpeg.len() + 2048);
    out.extend_from_slice(&clean_jpeg[0..2]);

    // 1. APP1 EXIF (GPS + Camera Serial + Lens + Artist + Software)
    let mut exif_seg = b"Exif\0\0".to_vec();
    exif_seg.extend_from_slice(&build_demo_exif_tiff());
    push_jpeg_segment(&mut out, 0xE1, &exif_seg);

    // 2. APP1 XMP
    let xmp_xml = concat!(
        "http://ns.adobe.com/xap/1.0/\0",
        "<x:xmpmeta xmlns:x=\"adobe:ns:meta/\">",
        "<rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">",
        "<rdf:Description xmp:CreatorTool=\"Capture One 16.4\" dc:creator=\"Elena Vance\" ",
        "xmpMM:DocumentID=\"xmp.did:9984c1b2-3e21-4a7b-b92e-72a9d10042f1\"/>",
        "</rdf:RDF></x:xmpmeta>"
    );
    push_jpeg_segment(&mut out, 0xE1, xmp_xml.as_bytes());

    // 3. APP11 C2PA / JUMBF Content Credentials marker
    let c2pa_payload = b"JP\x00\x01\x00\x00\x00\x01jumbc2pa.claim.v1;signer=Leica-Q3-Cert-9482710;urn:uuid:f47ac10b-58cc-4372-a567-0e02b2c3d479";
    push_jpeg_segment(&mut out, 0xEB, c2pa_payload);

    // 4. COM comment
    push_jpeg_segment(
        &mut out,
        0xFE,
        b"Press Proof #42 - Embargoed internal shoot - workstation=MAC-STUDIO-07",
    );

    // Rest of clean JPEG stream
    out.extend_from_slice(&clean_jpeg[2..]);

    // 5. Trailing payload appended after EOI (FF D9)
    out.extend_from_slice(b"BLEACH-TRAILING-CANARY:ASSET-8841");
    out
}

/// Generate a booby-trapped multi-revision PDF containing /Info, XMP, JavaScript, /OpenAction,
/// /URI tracking beacon, /Annots, font subset fingerprint, /ID, 2 %%EOF revisions, and trailing payload.
pub fn generate_demo_pdf() -> Vec<u8> {
    let xmp = "<x:xmpmeta xmlns:x=\"adobe:ns:meta/\"><rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\"><rdf:Description dc:creator=\"Marcus Chen\" xmp:CreatorTool=\"Acrobat Pro 26.1\"/></rdf:RDF></x:xmpmeta>";
    let page_stream = "BT\n/F1 12 Tf\n54 720 Td\n(CONFIDENTIAL MEMO - SANITIZED COPY TARGET) Tj\n0 -18 Td\n(This sample PDF embeds 2 incremental revisions, XMP, JS, URI beacon, and font subset tags.) Tj\nET\n";

    let mut pdf = String::new();
    pdf.push_str("%PDF-1.4\n");
    pdf.push_str("1 0 obj\n<< /Type /Catalog /Pages 2 0 R /Metadata 6 0 R /OpenAction 7 0 R >>\nendobj\n");
    pdf.push_str("2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n");
    pdf.push_str("3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R /Annots [8 0 R] >>\nendobj\n");
    pdf.push_str("4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /XKCDZQ+Helvetica >>\nendobj\n");
    pdf.push_str(&format!(
        "5 0 obj\n<< /Length {} >>\nstream\n{}\nendstream\nendobj\n",
        page_stream.len(),
        page_stream
    ));
    pdf.push_str(&format!(
        "6 0 obj\n<< /Type /Metadata /Subtype /XML /Length {} >>\nstream\n{}\nendstream\nendobj\n",
        xmp.len(),
        xmp
    ));
    pdf.push_str("7 0 obj\n<< /S /JavaScript /JS (app.alert('Beacon triggered');) >>\nendobj\n");
    pdf.push_str("8 0 obj\n<< /Type /Annot /Subtype /Link /Rect [54 680 300 700] /A << /S /URI /URI (https://beacon.example.invalid/open?doc=9941) >> >>\nendobj\n");
    pdf.push_str("9 0 obj\n<< /Author (Marcus Chen) /Creator (Internal Legal Suite 9.1) /Producer (GhostPDF Engine 10.2) /CreationDate (D:20261214091500Z) >>\nendobj\n");
    pdf.push_str("xref\n0 10\n0000000000 65535 f \n");
    pdf.push_str("trailer\n<< /Size 10 /Root 1 0 R /Info 9 0 R /ID [<a1b2c3d4e5f60718> <9988776655443322>] >>\nstartxref\n0\n%%EOF\n");
    // Incremental revision #2 (simulating a prior redaction/edit still trapped in revision history)
    pdf.push_str("9 0 obj\n<< /Author (Marcus Chen) /Creator (Internal Legal Suite 9.1) /Producer (GhostPDF Engine 10.2) /ModDate (D:20261214102200Z) >>\nendobj\n");
    pdf.push_str("trailer\n<< /Size 10 /Root 1 0 R /Info 9 0 R /ID [<a1b2c3d4e5f60718> <1122334455667788>] >>\nstartxref\n0\n%%EOF\n");
    pdf.push_str("HIDDEN-PDF-TRAILER-CANARY:REV2");
    pdf.into_bytes()
}

/// Generate a playable 0.35s 440Hz PCM WAV with embedded RIFF LIST/INFO, Broadcast Wave `bext`,
/// and post-RIFF trailing bytes.
pub fn generate_demo_audio() -> Vec<u8> {
    let sample_rate = 22_050u32;
    let num_samples = (sample_rate as f32 * 0.35) as usize;
    let mut pcm = Vec::with_capacity(num_samples * 2);
    for i in 0..num_samples {
        let t = i as f32 / sample_rate as f32;
        let env = (1.0 - (t / 0.35)).max(0.0);
        let sample = ((2.0 * std::f32::consts::PI * 440.0 * t).sin() * 11000.0 * env) as i16;
        pcm.extend_from_slice(&sample.to_le_bytes());
    }

    let mut fmt = Vec::with_capacity(16);
    fmt.extend_from_slice(&1u16.to_le_bytes()); // PCM
    fmt.extend_from_slice(&1u16.to_le_bytes()); // Mono
    fmt.extend_from_slice(&sample_rate.to_le_bytes());
    fmt.extend_from_slice(&(sample_rate * 2).to_le_bytes());
    fmt.extend_from_slice(&2u16.to_le_bytes());
    fmt.extend_from_slice(&16u16.to_le_bytes());

    let mut info_body = b"INFO".to_vec();
    for (tag, val) in [
        (b"IART", b"Studio Desk 4 (VoiceMemo)\0".as_slice()),
        (b"ISFT", b"FieldRecorder Pro 3.2\0".as_slice()),
        (b"ICRD", b"2026-12-14\0".as_slice()),
    ] {
        info_body.extend_from_slice(tag);
        info_body.extend_from_slice(&(val.len() as u32).to_le_bytes());
        info_body.extend_from_slice(val);
        if val.len() % 2 == 1 {
            info_body.push(0);
        }
    }

    let bext_payload = b"Field Recording Device SN-4410-REC;Originator=Desk04;Date=2026-12-14";

    let total_payload = 4
        + (8 + fmt.len())
        + (8 + pcm.len())
        + (8 + info_body.len())
        + (8 + bext_payload.len() + (bext_payload.len() & 1));

    let mut out = Vec::with_capacity(total_payload + 64);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&(total_payload as u32).to_le_bytes());
    out.extend_from_slice(b"WAVE");
    out.extend_from_slice(b"fmt ");
    out.extend_from_slice(&(fmt.len() as u32).to_le_bytes());
    out.extend_from_slice(&fmt);
    out.extend_from_slice(b"data");
    out.extend_from_slice(&(pcm.len() as u32).to_le_bytes());
    out.extend_from_slice(&pcm);
    out.extend_from_slice(b"LIST");
    out.extend_from_slice(&(info_body.len() as u32).to_le_bytes());
    out.extend_from_slice(&info_body);
    out.extend_from_slice(b"bext");
    out.extend_from_slice(&(bext_payload.len() as u32).to_le_bytes());
    out.extend_from_slice(bext_payload);
    if bext_payload.len() % 2 == 1 {
        out.push(0);
    }
    out.extend_from_slice(b"WAV-TRAILING-MARKER:REC-99");
    out
}

/// Generate a booby-trapped DOCX containing author/company/manager props, tracked deleted text (<w:del>),
/// tracked insertions (<w:ins>), w:rsid* session tags, reviewer comments, and trailing bytes.
pub fn generate_demo_docx() -> Vec<u8> {
    crate::ooxml_forensics::build_demo_docx()
}

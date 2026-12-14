use crate::{
    BleachError, DecodedPayload, FileFormat, FileReport, Finding, Severity, finalize_report,
    hex_excerpt, sanitize_display_string,
};

pub fn inspect_audio(data: &[u8], format: FileFormat) -> Result<FileReport, BleachError> {
    let mut findings = Vec::new();
    let mut decoded_payloads = Vec::new();
    let mut summary_tags = Vec::new();
    let mut seq = 0usize;

    match format {
        FileFormat::Wav => {
            inspect_wav(data, &mut findings, &mut decoded_payloads, &mut summary_tags, &mut seq)
        }
        FileFormat::Mp3 => {
            inspect_mp3(data, &mut findings, &mut decoded_payloads, &mut summary_tags, &mut seq)
        }
        FileFormat::Flac => inspect_flac(data, &mut findings, &mut summary_tags, &mut seq),
        FileFormat::Mp4 => inspect_mp4(data, &mut findings, &mut summary_tags, &mut seq),
        _ => return Err(BleachError::UnsupportedFormat),
    }

    Ok(finalize_report(
        format,
        data,
        findings,
        decoded_payloads,
        None,
        summary_tags,
    ))
}

pub fn scrub_audio(
    data: &[u8],
    format: FileFormat,
) -> Result<(Vec<u8>, FileFormat, Vec<String>), BleachError> {
    match format {
        FileFormat::Wav => scrub_wav(data),
        FileFormat::Mp3 => scrub_mp3(data),
        FileFormat::Flac => scrub_flac(data),
        FileFormat::Mp4 => scrub_mp4(data),
        _ => Err(BleachError::UnsupportedFormat),
    }
}

// ---------------------------------------------------------------------------
// WAV (RIFF/WAVE) — preserves `fact` chunk for non-PCM codecs, rejects RF64 overflow
// ---------------------------------------------------------------------------

fn inspect_wav(
    data: &[u8],
    findings: &mut Vec<Finding>,
    decoded_payloads: &mut Vec<DecodedPayload>,
    summary_tags: &mut Vec<String>,
    seq: &mut usize,
) {
    if data.len() < 12 {
        return;
    }
    let declared_u32 = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
    if declared_u32 == 0xFFFF_FFFF {
        *seq += 1;
        findings.push(Finding {
            id: format!("aud-{:04}", *seq),
            category: "CONTAINER".to_string(),
            title: "RF64 / 64-bit WAV Header Detected".to_string(),
            detail: "RIFF size 0xFFFFFFFF indicates RF64 container (unsupported for lossless RIFF32 rewrite)".to_string(),
            severity: Severity::Warning,
            offset: 0,
            length: 12,
            hex_excerpt: hex_excerpt(data, 0, 12),
            removable: false,
        });
        return;
    }
    let declared = declared_u32 as usize;
    let riff_end = declared.saturating_add(8).min(data.len());
    let mut pos = 12usize;

    while pos + 8 <= riff_end {
        let id = &data[pos..pos + 4];
        let len = u32::from_le_bytes([data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]])
            as usize;
        let payload_start = pos + 8;
        let Some(payload_end) = payload_start.checked_add(len) else {
            break;
        };
        if payload_end > data.len() {
            break;
        }
        let payload = &data[payload_start..payload_end];

        match id {
            b"fmt " | b"data" | b"fact" => {}
            b"LIST" if payload.len() >= 4 && &payload[0..4] == b"INFO" => {
                if !summary_tags.iter().any(|t| t == "RIFF INFO") {
                    summary_tags.push("RIFF INFO".to_string());
                }
                let mut sub = 4usize;
                while sub + 8 <= payload.len() {
                    let sub_id = String::from_utf8_lossy(&payload[sub..sub + 4]).to_string();
                    let sub_len = u32::from_le_bytes([
                        payload[sub + 4],
                        payload[sub + 5],
                        payload[sub + 6],
                        payload[sub + 7],
                    ]) as usize;
                    let val_start = sub + 8;
                    let Some(val_end) = val_start.checked_add(sub_len) else {
                        break;
                    };
                    if val_end > payload.len() {
                        break;
                    }
                    let val = sanitize_display_string(
                        &String::from_utf8_lossy(&payload[val_start..val_end]),
                        180,
                    );
                    *seq += 1;
                    let sev = if matches!(
                        sub_id.as_str(),
                        "IART" | "IENG" | "ICOP" | "ISFT" | "ICRD"
                    ) {
                        Severity::Critical
                    } else {
                        Severity::Warning
                    };
                    findings.push(Finding {
                        id: format!("aud-{:04}", *seq),
                        category: "RIFF INFO".to_string(),
                        title: format!("WAV INFO Tag ({sub_id})"),
                        detail: val,
                        severity: sev,
                        offset: payload_start + sub,
                        length: sub_len + 8,
                        hex_excerpt: hex_excerpt(payload, sub, 24),
                        removable: true,
                    });
                    sub = val_end.saturating_add(sub_len & 1);
                }
            }
            b"bext" => {
                *seq += 1;
                if !summary_tags.iter().any(|t| t == "BWF BEXT") {
                    summary_tags.push("BWF BEXT".to_string());
                }
                let preview = sanitize_display_string(
                    &String::from_utf8_lossy(&payload[..payload.len().min(320)]),
                    180,
                );
                findings.push(Finding {
                    id: format!("aud-{:04}", *seq),
                    category: "BWF".to_string(),
                    title: "Broadcast Wave Extension (bext) Recorder Metadata".to_string(),
                    detail: preview,
                    severity: Severity::Critical,
                    offset: pos,
                    length: len + 8,
                    hex_excerpt: hex_excerpt(data, pos, 28),
                    removable: true,
                });
            }
            b"id3 " | b"ID3 " => {
                *seq += 1;
                if !summary_tags.iter().any(|t| t == "ID3") {
                    summary_tags.push("ID3".to_string());
                }
                findings.push(Finding {
                    id: format!("aud-{:04}", *seq),
                    category: "ID3".to_string(),
                    title: "Embedded ID3 Chunk inside WAV".to_string(),
                    detail: format!("{len} bytes of embedded ID3 tags"),
                    severity: Severity::Warning,
                    offset: pos,
                    length: len + 8,
                    hex_excerpt: hex_excerpt(data, pos, 24),
                    removable: true,
                });
            }
            _ => {
                let tag = String::from_utf8_lossy(id).to_string();
                *seq += 1;
                findings.push(Finding {
                    id: format!("aud-{:04}", *seq),
                    category: "WAV CHUNK".to_string(),
                    title: format!("Non-Audio WAV Chunk '{tag}'"),
                    detail: format!(
                        "{len} bytes — {}",
                        sanitize_display_string(&String::from_utf8_lossy(payload), 140)
                    ),
                    severity: Severity::Warning,
                    offset: pos,
                    length: len + 8,
                    hex_excerpt: hex_excerpt(data, pos, 24),
                    removable: true,
                });
            }
        }

        pos = payload_end.saturating_add(len & 1);
    }

    if declared.saturating_add(8) < data.len() {
        let trail_off = declared + 8;
        let trail = &data[trail_off..];
        *seq += 1;
        summary_tags.push("TRAILING PAYLOAD".to_string());
        findings.push(Finding {
            id: format!("aud-{:04}", *seq),
            category: "STEGANOGRAPHY".to_string(),
            title: "Trailing Bytes After WAV RIFF Boundary".to_string(),
            detail: format!("{} unexpected trailing bytes", trail.len()),
            severity: Severity::Critical,
            offset: trail_off,
            length: trail.len(),
            hex_excerpt: hex_excerpt(data, trail_off, 28),
            removable: true,
        });
        if let Ok(txt) = std::str::from_utf8(&trail[..trail.len().min(256)]) {
            let clean = sanitize_display_string(txt, 180);
            if clean.len() >= 4 {
                decoded_payloads.push(DecodedPayload {
                    scheme: "WAV Post-RIFF Trailing Payload".to_string(),
                    decoded_text: clean,
                    hex_bytes: hex::encode(&trail[..trail.len().min(64)]),
                    byte_len: trail.len(),
                    offset: trail_off,
                    confidence: "EXACT".to_string(),
                });
            }
        }
    }
}

fn scrub_wav(data: &[u8]) -> Result<(Vec<u8>, FileFormat, Vec<String>), BleachError> {
    if data.len() < 12 || &data[0..4] != b"RIFF" || &data[8..12] != b"WAVE" {
        return Err(BleachError::MalformedContainer("invalid WAV header".to_string()));
    }
    let declared_u32 = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
    if declared_u32 == 0xFFFF_FFFF {
        return Err(BleachError::MalformedContainer(
            "RF64 64-bit WAV container is not supported for lossless RIFF32 scrub".to_string(),
        ));
    }
    let declared = declared_u32 as usize;
    let riff_end = declared.saturating_add(8).min(data.len());
    let mut pos = 12usize;
    let mut fmt_chunk: Option<&[u8]> = None;
    let mut fact_chunk: Option<&[u8]> = None;
    let mut data_chunk: Option<&[u8]> = None;

    while pos + 8 <= riff_end {
        let id = &data[pos..pos + 4];
        let len = u32::from_le_bytes([data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]])
            as usize;
        let payload_start = pos + 8;
        let Some(payload_end) = payload_start.checked_add(len) else {
            break;
        };
        if payload_end > data.len() {
            break;
        }
        if id == b"fmt " && fmt_chunk.is_none() {
            fmt_chunk = Some(&data[payload_start..payload_end]);
        } else if id == b"fact" && fact_chunk.is_none() {
            fact_chunk = Some(&data[payload_start..payload_end]);
        } else if id == b"data" && data_chunk.is_none() {
            data_chunk = Some(&data[payload_start..payload_end]);
        }
        pos = payload_end.saturating_add(len & 1);
    }

    let (Some(fmt), Some(pcm)) = (fmt_chunk, data_chunk) else {
        return Err(BleachError::MalformedContainer(
            "WAV missing fmt or data chunk".to_string(),
        ));
    };

    // Preserve `fact` chunk only for non-PCM codecs (format tag != 1, e.g. IEEE float or mu-law)
    let is_non_pcm = fmt.len() >= 2 && u16::from_le_bytes([fmt[0], fmt[1]]) != 1;
    let kept_fact = if is_non_pcm { fact_chunk } else { None };

    let fmt_pad = fmt.len() & 1;
    let fact_bytes = kept_fact
        .map(|f| 8 + f.len() + (f.len() & 1))
        .unwrap_or(0);
    let pcm_pad = pcm.len() & 1;
    let total_riff_payload = 4 + 8 + fmt.len() + fmt_pad + fact_bytes + 8 + pcm.len() + pcm_pad;
    let riff_size = u32::try_from(total_riff_payload)
        .map_err(|_| BleachError::MalformedContainer("WAV exceeds 4 GiB RIFF limit".to_string()))?;

    let mut out = Vec::with_capacity(total_riff_payload + 8);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&riff_size.to_le_bytes());
    out.extend_from_slice(b"WAVE");
    out.extend_from_slice(b"fmt ");
    out.extend_from_slice(&(fmt.len() as u32).to_le_bytes());
    out.extend_from_slice(fmt);
    if fmt_pad == 1 {
        out.push(0);
    }
    if let Some(fact) = kept_fact {
        out.extend_from_slice(b"fact");
        out.extend_from_slice(&(fact.len() as u32).to_le_bytes());
        out.extend_from_slice(fact);
        if (fact.len() & 1) == 1 {
            out.push(0);
        }
    }
    out.extend_from_slice(b"data");
    out.extend_from_slice(&(pcm.len() as u32).to_le_bytes());
    out.extend_from_slice(pcm);
    if pcm_pad == 1 {
        out.push(0);
    }

    Ok((
        out,
        FileFormat::Wav,
        vec![
            "Losslessly rebuilt WAV retaining only fmt (+ fact for non-PCM) + data chunks (all INFO/bext/ID3/JUNK & trailing bytes purged).".to_string(),
        ],
    ))
}

// ---------------------------------------------------------------------------
// MP3 — stacked ID3v2, ID3v2.4 footer, Lyrics3, ID3v1, APEv2, strict MPEG sync
// ---------------------------------------------------------------------------

fn parse_synchsafe_u32(b: &[u8]) -> usize {
    (((b[0] & 0x7F) as usize) << 21)
        | (((b[1] & 0x7F) as usize) << 14)
        | (((b[2] & 0x7F) as usize) << 7)
        | ((b[3] & 0x7F) as usize)
}

fn id3v2_total_len(data: &[u8], off: usize) -> Option<usize> {
    if off + 10 > data.len() || &data[off..off + 3] != b"ID3" {
        return None;
    }
    let ver = data[off + 3];
    let flags = data[off + 5];
    let tag_size = parse_synchsafe_u32(&data[off + 6..off + 10]);
    let footer_len = if ver == 4 && (flags & 0x10) != 0 {
        10usize
    } else {
        0usize
    };
    let total = (10usize)
        .saturating_add(tag_size)
        .saturating_add(footer_len);
    Some(total.min(data.len().saturating_sub(off)))
}

/// Validate a 4-byte MPEG audio frame header to avoid false sync inside padding/garbage.
fn is_valid_mpeg_frame_header(data: &[u8], pos: usize) -> bool {
    if pos + 4 > data.len() {
        return false;
    }
    let b0 = data[pos];
    let b1 = data[pos + 1];
    let b2 = data[pos + 2];
    let sync = b0 == 0xFF && (b1 & 0xE0) == 0xE0;
    let version = (b1 >> 3) & 0x03; // 01 is reserved
    let layer = (b1 >> 1) & 0x03; // 00 is reserved
    let bitrate_idx = (b2 >> 4) & 0x0F; // 15 is invalid
    let sr_idx = (b2 >> 2) & 0x03; // 3 is reserved
    sync && version != 1 && layer != 0 && bitrate_idx != 15 && sr_idx != 3
}

/// Compute verified Xing/Info header offset inside an MPEG frame header.
fn xing_offset_in_frame(header: &[u8]) -> usize {
    if header.len() < 4 {
        return 36;
    }
    let version = (header[1] >> 3) & 0x03; // 3 = MPEG1
    let channel_mode = (header[3] >> 6) & 0x03; // 3 = mono
    let side_info = match (version == 3, channel_mode == 3) {
        (true, false) => 32,
        (true, true) => 17,
        (false, false) => 17,
        (false, true) => 9,
    };
    4 + side_info
}

fn find_lyrics3_range(data: &[u8], tail_end: usize) -> Option<(usize, usize)> {
    // Lyrics3v2 ends with `LYRICS200` preceded by 6 ASCII decimal digits giving byte length from `LYRICSBEGIN`
    if tail_end < 15 {
        return None;
    }
    if &data[tail_end - 9..tail_end] == b"LYRICS200" {
        let len_str = std::str::from_utf8(&data[tail_end - 15..tail_end - 9]).ok()?;
        let body_len = len_str.parse::<usize>().ok()?;
        let start = tail_end.checked_sub(15)?.checked_sub(body_len)?;
        if data.get(start..start + 11) == Some(b"LYRICSBEGIN") {
            return Some((start, tail_end));
        }
    }
    None
}

fn decode_id3_text(payload: &[u8]) -> String {
    if payload.is_empty() {
        return String::new();
    }
    match payload[0] {
        0 | 3 => sanitize_display_string(&String::from_utf8_lossy(&payload[1..]), 180),
        1 | 2 => {
            let body = &payload[1..];
            let (le, bytes) = if body.len() >= 2 && body[0] == 0xFF && body[1] == 0xFE {
                (true, &body[2..])
            } else if body.len() >= 2 && body[0] == 0xFE && body[1] == 0xFF {
                (false, &body[2..])
            } else {
                (false, body)
            };
            let u16s: Vec<u16> = bytes
                .as_chunks::<2>().0.iter()
                .map(|c| {
                    if le {
                        u16::from_le_bytes([c[0], c[1]])
                    } else {
                        u16::from_be_bytes([c[0], c[1]])
                    }
                })
                .collect();
            sanitize_display_string(&String::from_utf16_lossy(&u16s), 180)
        }
        _ => sanitize_display_string(&String::from_utf8_lossy(payload), 180),
    }
}

fn inspect_mp3(
    data: &[u8],
    findings: &mut Vec<Finding>,
    _decoded_payloads: &mut Vec<DecodedPayload>,
    summary_tags: &mut Vec<String>,
    seq: &mut usize,
) {
    let mut audio_start = 0usize;

    // 1. Walk stacked ID3v2 headers (handles multiple prepended ID3v2 tags + v2.4 footers)
    let mut tag_iter = 0usize;
    while tag_iter < 8 {
        let Some(total_len) = id3v2_total_len(data, audio_start) else {
            break;
        };
        if total_len < 10 {
            break;
        }
        let ver = data[audio_start + 3];
        let end = audio_start + total_len;
        if !summary_tags.iter().any(|t| t == "ID3V2") {
            summary_tags.push("ID3V2".to_string());
        }
        *seq += 1;
        findings.push(Finding {
            id: format!("aud-{:04}", *seq),
            category: "ID3V2".to_string(),
            title: format!("ID3v2.{ver} Tag Header"),
            detail: format!("{total_len} bytes of prepended ID3v2 metadata"),
            severity: Severity::Warning,
            offset: audio_start,
            length: total_len,
            hex_excerpt: hex_excerpt(data, audio_start, 24),
            removable: true,
        });

        if ver == 3 || ver == 4 {
            let mut pos = audio_start + 10;
            // Skip optional extended header if flags & 0x40
            if (data[audio_start + 5] & 0x40) != 0 && pos + 4 <= end {
                let ext_size = if ver == 4 {
                    parse_synchsafe_u32(&data[pos..pos + 4])
                } else {
                    u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]])
                        as usize
                        + 4
                };
                pos = pos.saturating_add(ext_size).min(end);
            }
            while pos + 10 <= end {
                let fid = &data[pos..pos + 4];
                if fid == [0, 0, 0, 0]
                    || !fid.iter().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
                {
                    break;
                }
                let flen = if ver == 4 {
                    parse_synchsafe_u32(&data[pos + 4..pos + 8])
                } else {
                    u32::from_be_bytes([
                        data[pos + 4],
                        data[pos + 5],
                        data[pos + 6],
                        data[pos + 7],
                    ]) as usize
                };
                let fstart = pos + 10;
                let Some(fend) = fstart.checked_add(flen) else {
                    break;
                };
                if fend > end || flen == 0 {
                    break;
                }
                let fid_str = String::from_utf8_lossy(fid).to_string();
                let detail = if fid[0] == b'T' {
                    decode_id3_text(&data[fstart..fend])
                } else {
                    sanitize_display_string(
                        &String::from_utf8_lossy(&data[fstart..fend.min(fstart + 160)]),
                        160,
                    )
                };
                *seq += 1;
                let sev = if matches!(
                    fid_str.as_str(),
                    "TPE1" | "TSSE" | "TENC" | "PRIV" | "TXXX" | "COMM"
                ) {
                    Severity::Critical
                } else {
                    Severity::Warning
                };
                findings.push(Finding {
                    id: format!("aud-{:04}", *seq),
                    category: "ID3V2 FRAME".to_string(),
                    title: format!("ID3v2 Frame {fid_str}"),
                    detail: if detail.is_empty() {
                        format!("{flen} bytes")
                    } else {
                        detail
                    },
                    severity: sev,
                    offset: pos,
                    length: flen + 10,
                    hex_excerpt: hex_excerpt(data, pos, 24),
                    removable: true,
                });
                pos = fend;
            }
        }
        audio_start = end;
        tag_iter += 1;
    }

    // 2. LAME / Xing / Info encoder fingerprint inside verified Xing/Info header region of first MPEG frame
    let mut frame_pos = audio_start;
    while frame_pos + 4 <= data.len() && frame_pos < audio_start + 2048 {
        if is_valid_mpeg_frame_header(data, frame_pos) {
            break;
        }
        frame_pos += 1;
    }
    if frame_pos + 4 <= data.len() && is_valid_mpeg_frame_header(data, frame_pos) {
        let xing_off = xing_offset_in_frame(&data[frame_pos..]);
        let scan_start = frame_pos.saturating_add(xing_off).min(data.len());
        let scan_end = scan_start.saturating_add(256).min(data.len());
        if scan_end > scan_start {
            let head = &data[scan_start..scan_end];
            for marker in [
                b"LAME".as_slice(),
                b"Xing".as_slice(),
                b"Info".as_slice(),
                b"Lavf".as_slice(),
            ] {
                if let Some(rel) = head.windows(marker.len()).position(|w| w == marker) {
                    let off = scan_start + rel;
                    let snippet = sanitize_display_string(
                        &String::from_utf8_lossy(&data[off..off.saturating_add(24).min(data.len())]),
                        32,
                    );
                    *seq += 1;
                    if !summary_tags.iter().any(|t| t == "ENCODER TAG") {
                        summary_tags.push("ENCODER TAG".to_string());
                    }
                    findings.push(Finding {
                        id: format!("aud-{:04}", *seq),
                        category: "ENCODER".to_string(),
                        title: format!(
                            "MP3 Encoder Fingerprint ({})",
                            String::from_utf8_lossy(marker)
                        ),
                        detail: format!("Embedded encoder tag: '{snippet}'"),
                        severity: Severity::Warning,
                        offset: off,
                        length: 20,
                        hex_excerpt: hex_excerpt(data, off, 20),
                        removable: true,
                    });
                    break;
                }
            }
        }
    }

    // 3. Trailing ID3v1 (128 bytes)
    let mut tail_end = data.len();
    if data.len() >= 128 && &data[data.len() - 128..data.len() - 125] == b"TAG" {
        let off = data.len() - 128;
        let title =
            sanitize_display_string(&String::from_utf8_lossy(&data[off + 3..off + 33]), 40);
        let artist =
            sanitize_display_string(&String::from_utf8_lossy(&data[off + 33..off + 63]), 40);
        *seq += 1;
        if !summary_tags.iter().any(|t| t == "ID3V1") {
            summary_tags.push("ID3V1".to_string());
        }
        findings.push(Finding {
            id: format!("aud-{:04}", *seq),
            category: "ID3V1".to_string(),
            title: "Trailing ID3v1 128-Byte Tag".to_string(),
            detail: format!("Title='{title}' Artist='{artist}'"),
            severity: Severity::Warning,
            offset: off,
            length: 128,
            hex_excerpt: hex_excerpt(data, off, 28),
            removable: true,
        });
        tail_end = off;
    }

    // 4. Trailing Lyrics3v2
    if let Some((l_start, l_end)) = find_lyrics3_range(data, tail_end) {
        *seq += 1;
        findings.push(Finding {
            id: format!("aud-{:04}", *seq),
            category: "LYRICS3".to_string(),
            title: "Trailing Lyrics3v2 Metadata Block".to_string(),
            detail: format!("{} bytes of Lyrics3v2 tag metadata", l_end - l_start),
            severity: Severity::Warning,
            offset: l_start,
            length: l_end - l_start,
            hex_excerpt: hex_excerpt(data, l_start, 24),
            removable: true,
        });
        tail_end = l_start;
    }

    // 5. APEv2 footer
    if tail_end >= 32 && &data[tail_end - 32..tail_end - 24] == b"APETAGEX" {
        let ape_size = u32::from_le_bytes([
            data[tail_end - 20],
            data[tail_end - 19],
            data[tail_end - 18],
            data[tail_end - 17],
        ]) as usize;
        let ape_start = tail_end.saturating_sub(ape_size.saturating_add(32));
        *seq += 1;
        findings.push(Finding {
            id: format!("aud-{:04}", *seq),
            category: "APEV2".to_string(),
            title: "Trailing APEv2 Metadata Tag".to_string(),
            detail: format!("{} bytes of APEv2 metadata", tail_end - ape_start),
            severity: Severity::Warning,
            offset: ape_start,
            length: tail_end - ape_start,
            hex_excerpt: hex_excerpt(data, tail_end - 32, 24),
            removable: true,
        });
    }
}

fn scrub_mp3(data: &[u8]) -> Result<(Vec<u8>, FileFormat, Vec<String>), BleachError> {
    let mut start = 0usize;
    // Strip all stacked ID3v2 headers (including ID3v2.4 footers)
    for _ in 0..8 {
        let Some(total_len) = id3v2_total_len(data, start) else {
            break;
        };
        if total_len == 0 {
            break;
        }
        start = start.saturating_add(total_len).min(data.len());
    }

    let mut end = data.len();
    if end >= start + 128 && &data[end - 128..end - 125] == b"TAG" {
        end -= 128;
    }
    if let Some((l_start, _)) = find_lyrics3_range(data, end)
        && l_start >= start {
            end = l_start;
        }
    if end >= start + 32 && &data[end - 32..end - 24] == b"APETAGEX" {
        let ape_size = u32::from_le_bytes([
            data[end - 20],
            data[end - 19],
            data[end - 18],
            data[end - 17],
        ]) as usize;
        end = end.saturating_sub(ape_size.saturating_add(32)).max(start);
    }

    // Advance to first valid 4-byte MPEG frame sync header
    while start + 4 <= end && !is_valid_mpeg_frame_header(data, start) {
        start += 1;
    }
    if start + 4 > end {
        return Err(BleachError::MalformedContainer(
            "no valid MPEG audio frames found".to_string(),
        ));
    }

    let mut clean = data[start..end].to_vec();

    // Neutralize all LAME/Xing/Info/Lavf encoder strings inside the verified Xing/Info header window
    let xing_off = xing_offset_in_frame(&clean);
    let wipe_limit = clean.len().min(xing_off.saturating_add(256));
    if wipe_limit > xing_off {
        for marker in [
            b"LAME".as_slice(),
            b"Xing".as_slice(),
            b"Info".as_slice(),
            b"Lavf".as_slice(),
        ] {
            while let Some(rel) = clean[xing_off..wipe_limit]
                .windows(marker.len())
                .position(|w| w == marker)
            {
                let pos = xing_off + rel;
                let wipe_end = (pos + 24).min(clean.len());
                for b in &mut clean[pos..wipe_end] {
                    *b = 0;
                }
            }
        }
    }

    Ok((
        clean,
        FileFormat::Mp3,
        vec![
            "Stripped stacked ID3v2/v2.4 footers, ID3v1, Lyrics3, APEv2, and neutralized verified Xing/LAME encoder fingerprints while preserving MPEG frames.".to_string(),
        ],
    ))
}

// ---------------------------------------------------------------------------
// FLAC (fLaC metadata blocks + VORBIS_COMMENT)
// ---------------------------------------------------------------------------

fn inspect_flac(
    data: &[u8],
    findings: &mut Vec<Finding>,
    summary_tags: &mut Vec<String>,
    seq: &mut usize,
) {
    if data.len() < 4 || &data[0..4] != b"fLaC" {
        return;
    }
    let mut pos = 4usize;
    while pos + 4 <= data.len() {
        let header = data[pos];
        let is_last = (header & 0x80) != 0;
        let block_type = header & 0x7F;
        let block_len = ((data[pos + 1] as usize) << 16)
            | ((data[pos + 2] as usize) << 8)
            | (data[pos + 3] as usize);
        let payload_start = pos + 4;
        let Some(payload_end) = payload_start.checked_add(block_len) else {
            break;
        };
        if payload_end > data.len() {
            break;
        }
        let payload = &data[payload_start..payload_end];

        match block_type {
            0 => {}
            4 => {
                if !summary_tags.iter().any(|t| t == "VORBIS COMMENT") {
                    summary_tags.push("VORBIS COMMENT".to_string());
                }
                if payload.len() >= 4 {
                    let vlen =
                        u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]])
                            as usize;
                    if 4 + vlen <= payload.len() {
                        let vendor = sanitize_display_string(
                            &String::from_utf8_lossy(&payload[4..4 + vlen]),
                            120,
                        );
                        *seq += 1;
                        findings.push(Finding {
                            id: format!("aud-{:04}", *seq),
                            category: "VORBIS".to_string(),
                            title: "FLAC Vorbis Encoder Vendor String".to_string(),
                            detail: vendor,
                            severity: Severity::Warning,
                            offset: payload_start,
                            length: 4 + vlen,
                            hex_excerpt: hex_excerpt(payload, 0, 24),
                            removable: true,
                        });

                        let mut cur = 4 + vlen;
                        if cur + 4 <= payload.len() {
                            let count = u32::from_le_bytes([
                                payload[cur],
                                payload[cur + 1],
                                payload[cur + 2],
                                payload[cur + 3],
                            ]) as usize;
                            cur += 4;
                            for _ in 0..count.min(128) {
                                if cur + 4 > payload.len() {
                                    break;
                                }
                                let clen = u32::from_le_bytes([
                                    payload[cur],
                                    payload[cur + 1],
                                    payload[cur + 2],
                                    payload[cur + 3],
                                ]) as usize;
                                cur += 4;
                                if cur + clen > payload.len() {
                                    break;
                                }
                                let tag = sanitize_display_string(
                                    &String::from_utf8_lossy(&payload[cur..cur + clen]),
                                    180,
                                );
                                *seq += 1;
                                findings.push(Finding {
                                    id: format!("aud-{:04}", *seq),
                                    category: "VORBIS".to_string(),
                                    title: "FLAC Vorbis Comment Tag".to_string(),
                                    detail: tag,
                                    severity: Severity::Critical,
                                    offset: payload_start + cur,
                                    length: clen,
                                    hex_excerpt: hex_excerpt(payload, cur, 24),
                                    removable: true,
                                });
                                cur += clen;
                            }
                        }
                    }
                }
            }
            1 => {
                *seq += 1;
                findings.push(Finding {
                    id: format!("aud-{:04}", *seq),
                    category: "FLAC BLOCK".to_string(),
                    title: "FLAC PADDING Metadata Block".to_string(),
                    detail: format!("{block_len} bytes of padding block"),
                    severity: Severity::Info,
                    offset: pos,
                    length: block_len + 4,
                    hex_excerpt: hex_excerpt(data, pos, 16),
                    removable: true,
                });
            }
            2 | 3 | 5 | 6 => {
                let bname = match block_type {
                    2 => "APPLICATION",
                    3 => "SEEKTABLE",
                    5 => "CUESHEET",
                    6 => "PICTURE",
                    _ => "METADATA",
                };
                *seq += 1;
                findings.push(Finding {
                    id: format!("aud-{:04}", *seq),
                    category: "FLAC BLOCK".to_string(),
                    title: format!("FLAC {bname} Metadata Block"),
                    detail: format!("{block_len} bytes of non-audio metadata"),
                    severity: if block_type == 6 {
                        Severity::Warning
                    } else {
                        Severity::Info
                    },
                    offset: pos,
                    length: block_len + 4,
                    hex_excerpt: hex_excerpt(data, pos, 24),
                    removable: true,
                });
            }
            _ => {}
        }

        pos = payload_end;
        if is_last {
            break;
        }
    }
}

fn scrub_flac(data: &[u8]) -> Result<(Vec<u8>, FileFormat, Vec<String>), BleachError> {
    if data.len() < 42 || &data[0..4] != b"fLaC" {
        return Err(BleachError::MalformedContainer("invalid FLAC header".to_string()));
    }
    let mut pos = 4usize;
    let mut streaminfo: Option<&[u8]> = None;

    while pos + 4 <= data.len() {
        let header = data[pos];
        let is_last = (header & 0x80) != 0;
        let block_type = header & 0x7F;
        let block_len = ((data[pos + 1] as usize) << 16)
            | ((data[pos + 2] as usize) << 8)
            | (data[pos + 3] as usize);
        let payload_start = pos + 4;
        let Some(payload_end) = payload_start.checked_add(block_len) else {
            return Err(BleachError::MalformedContainer(
                "truncated FLAC metadata block".to_string(),
            ));
        };
        if payload_end > data.len() {
            return Err(BleachError::MalformedContainer(
                "FLAC block exceeds file size".to_string(),
            ));
        }
        if block_type == 0 && streaminfo.is_none() {
            streaminfo = Some(&data[payload_start..payload_end]);
        }
        pos = payload_end;
        if is_last {
            break;
        }
    }

    let Some(si) = streaminfo else {
        return Err(BleachError::MalformedContainer(
            "FLAC missing STREAMINFO block".to_string(),
        ));
    };
    if si.len() != 34 {
        return Err(BleachError::MalformedContainer(
            "invalid FLAC STREAMINFO length".to_string(),
        ));
    }

    let audio_frames = &data[pos..];
    let mut out = Vec::with_capacity(4 + 4 + 34 + audio_frames.len());
    out.extend_from_slice(b"fLaC");
    out.push(0x80);
    out.extend_from_slice(&[0x00, 0x00, 34]);
    out.extend_from_slice(si);
    out.extend_from_slice(audio_frames);

    Ok((
        out,
        FileFormat::Flac,
        vec![
            "Losslessly rebuilt FLAC retaining only STREAMINFO + raw audio frames (Vorbis comments, pictures, application & padding blocks purged).".to_string(),
        ],
    ))
}

// ---------------------------------------------------------------------------
// MP4 / M4A — exposes & zeroes mvhd/tkhd/mdhd timestamps, handles multi-mdat stco/co64
// ---------------------------------------------------------------------------

fn read_mp4_box_header(data: &[u8], pos: usize, limit: usize) -> Option<([u8; 4], usize, usize)> {
    if pos + 8 > limit {
        return None;
    }
    let size32 =
        u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]) as usize;
    let fourcc = [data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]];
    let (hdr_len, box_size) = if size32 == 1 {
        if pos + 16 > limit {
            return None;
        }
        let s64 = u64::from_be_bytes([
            data[pos + 8],
            data[pos + 9],
            data[pos + 10],
            data[pos + 11],
            data[pos + 12],
            data[pos + 13],
            data[pos + 14],
            data[pos + 15],
        ]);
        (16usize, usize::try_from(s64).ok()?)
    } else if size32 == 0 {
        (8usize, limit - pos)
    } else {
        (8usize, size32)
    };
    if box_size < hdr_len || pos.checked_add(box_size)? > limit {
        return None;
    }
    Some((fourcc, hdr_len, box_size))
}

fn read_mp4_header_timestamps(payload: &[u8]) -> Option<(u64, u64)> {
    if payload.len() < 4 {
        return None;
    }
    let version = payload[0];
    if version == 0 && payload.len() >= 12 {
        let c = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]) as u64;
        let m = u32::from_be_bytes([payload[8], payload[9], payload[10], payload[11]]) as u64;
        Some((c, m))
    } else if version == 1 && payload.len() >= 20 {
        let c = u64::from_be_bytes([
            payload[4], payload[5], payload[6], payload[7], payload[8], payload[9], payload[10],
            payload[11],
        ]);
        let m = u64::from_be_bytes([
            payload[12],
            payload[13],
            payload[14],
            payload[15],
            payload[16],
            payload[17],
            payload[18],
            payload[19],
        ]);
        Some((c, m))
    } else {
        None
    }
}

fn zero_mp4_header_timestamps(box_bytes: &mut [u8], hdr: usize) {
    let payload = match box_bytes.get_mut(hdr..) {
        Some(p) => p,
        None => return,
    };
    if payload.len() < 4 {
        return;
    }
    let version = payload[0];
    if version == 0 && payload.len() >= 12 {
        payload[4..12].fill(0);
    } else if version == 1 && payload.len() >= 20 {
        payload[4..20].fill(0);
    }
}

fn inspect_mp4_boxes(
    data: &[u8],
    start: usize,
    end: usize,
    depth: usize,
    findings: &mut Vec<Finding>,
    summary_tags: &mut Vec<String>,
    seq: &mut usize,
) {
    if depth > 8 {
        return;
    }
    let mut pos = start;
    while pos + 8 <= end {
        let Some((fourcc, hdr, size)) = read_mp4_box_header(data, pos, end) else {
            break;
        };
        let payload_start = pos + hdr;
        let box_end = pos + size;
        match &fourcc {
            b"moov" | b"trak" | b"mdia" | b"minf" | b"stbl" => {
                inspect_mp4_boxes(
                    data,
                    payload_start,
                    box_end,
                    depth + 1,
                    findings,
                    summary_tags,
                    seq,
                );
            }
            b"mvhd" | b"tkhd" | b"mdhd" => {
                if let Some((created, modified)) =
                    read_mp4_header_timestamps(&data[payload_start..box_end])
                    && (created > 0 || modified > 0) {
                        let bname = String::from_utf8_lossy(&fourcc).to_string();
                        *seq += 1;
                        if !summary_tags.iter().any(|t| t == "MP4 TIMESTAMPS") {
                            summary_tags.push("MP4 TIMESTAMPS".to_string());
                        }
                        findings.push(Finding {
                            id: format!("aud-{:04}", *seq),
                            category: "TIMESTAMP".to_string(),
                            title: format!("MP4 '{bname}' Header Creation/Modification Timestamps"),
                            detail: format!(
                                "creation_time={created}s, modification_time={modified}s (MP4 epoch 1904-01-01 UTC)"
                            ),
                            severity: Severity::Warning,
                            offset: payload_start + 4,
                            length: if data[payload_start] == 1 { 16 } else { 8 },
                            hex_excerpt: hex_excerpt(data, payload_start, 20),
                            removable: true,
                        });
                    }
            }
            b"udta" => {
                *seq += 1;
                if !summary_tags.iter().any(|t| t == "MP4 UDTA/META") {
                    summary_tags.push("MP4 UDTA/META".to_string());
                }
                findings.push(Finding {
                    id: format!("aud-{:04}", *seq),
                    category: "MP4 META".to_string(),
                    title: "MP4 User Data Container (udta)".to_string(),
                    detail: format!("{size} bytes of container metadata"),
                    severity: Severity::Warning,
                    offset: pos,
                    length: size,
                    hex_excerpt: hex_excerpt(data, pos, 24),
                    removable: true,
                });
                inspect_mp4_boxes(
                    data,
                    payload_start,
                    box_end,
                    depth + 1,
                    findings,
                    summary_tags,
                    seq,
                );
            }
            b"meta" => {
                if payload_start + 4 <= box_end {
                    inspect_mp4_boxes(
                        data,
                        payload_start + 4,
                        box_end,
                        depth + 1,
                        findings,
                        summary_tags,
                        seq,
                    );
                }
            }
            b"ilst" => {
                let mut cur = payload_start;
                while cur + 8 <= box_end {
                    let Some((atom, ahdr, asize)) = read_mp4_box_header(data, cur, box_end) else {
                        break;
                    };
                    let atom_end = cur + asize;
                    let atom_name = String::from_utf8_lossy(&atom).to_string();
                    let raw_slice = &data[cur + ahdr..atom_end];
                    let val = if let Some(dpos) = raw_slice.windows(4).position(|w| w == b"data") {
                        let text_start = dpos + 12;
                        if text_start < raw_slice.len() {
                            sanitize_display_string(
                                &String::from_utf8_lossy(&raw_slice[text_start..]),
                                180,
                            )
                        } else {
                            format!("{asize} bytes")
                        }
                    } else {
                        sanitize_display_string(&String::from_utf8_lossy(raw_slice), 180)
                    };
                    *seq += 1;
                    let sev = if &atom == b"apID"
                        || &atom == b"ownr"
                        || &atom == b"\xA9too"
                        || &atom == b"\xA9ART"
                    {
                        Severity::Critical
                    } else {
                        Severity::Warning
                    };
                    findings.push(Finding {
                        id: format!("aud-{:04}", *seq),
                        category: "MP4 ILST".to_string(),
                        title: format!("MP4 Metadata Atom '{atom_name}'"),
                        detail: val,
                        severity: sev,
                        offset: cur,
                        length: asize,
                        hex_excerpt: hex_excerpt(data, cur, 24),
                        removable: true,
                    });
                    cur = atom_end;
                }
            }
            b"uuid" => {
                *seq += 1;
                if !summary_tags.iter().any(|t| t == "MP4 UUID/XMP") {
                    summary_tags.push("MP4 UUID/XMP".to_string());
                }
                findings.push(Finding {
                    id: format!("aud-{:04}", *seq),
                    category: "MP4 UUID".to_string(),
                    title: "MP4 Custom UUID / XMP Box".to_string(),
                    detail: format!(
                        "{size} bytes — {}",
                        sanitize_display_string(
                            &String::from_utf8_lossy(
                                &data[payload_start..box_end.min(payload_start + 180)]
                            ),
                            160
                        )
                    ),
                    severity: Severity::Critical,
                    offset: pos,
                    length: size,
                    hex_excerpt: hex_excerpt(data, pos, 28),
                    removable: true,
                });
            }
            b"free" | b"skip" => {
                *seq += 1;
                findings.push(Finding {
                    id: format!("aud-{:04}", *seq),
                    category: "MP4 PADDING".to_string(),
                    title: format!(
                        "MP4 '{}' Padding / Slack Box",
                        String::from_utf8_lossy(&fourcc)
                    ),
                    detail: format!("{size} bytes of unused slack space"),
                    severity: Severity::Info,
                    offset: pos,
                    length: size,
                    hex_excerpt: hex_excerpt(data, pos, 20),
                    removable: true,
                });
            }
            _ => {}
        }
        pos = box_end;
    }
}

fn inspect_mp4(
    data: &[u8],
    findings: &mut Vec<Finding>,
    summary_tags: &mut Vec<String>,
    seq: &mut usize,
) {
    inspect_mp4_boxes(data, 0, data.len(), 0, findings, summary_tags, seq);
}

fn filter_mp4_container(
    data: &[u8],
    start: usize,
    end: usize,
    depth: usize,
) -> Result<Vec<u8>, BleachError> {
    let mut out = Vec::new();
    if depth > 8 {
        out.extend_from_slice(&data[start..end]);
        return Ok(out);
    }
    let mut pos = start;
    while pos + 8 <= end {
        let Some((fourcc, hdr, size)) = read_mp4_box_header(data, pos, end) else {
            break;
        };
        let box_end = pos + size;
        match &fourcc {
            b"udta" | b"meta" | b"uuid" | b"free" | b"skip" => {}
            b"mvhd" | b"tkhd" | b"mdhd" => {
                let mut cloned = data[pos..box_end].to_vec();
                zero_mp4_header_timestamps(&mut cloned, hdr);
                out.extend_from_slice(&cloned);
            }
            b"moov" | b"trak" | b"mdia" | b"minf" | b"stbl" => {
                let children = filter_mp4_container(data, pos + hdr, box_end, depth + 1)?;
                let total = 8usize.checked_add(children.len()).ok_or_else(|| {
                    BleachError::MalformedContainer("MP4 container size overflow".to_string())
                })?;
                let new_size = u32::try_from(total).map_err(|_| {
                    BleachError::MalformedContainer("MP4 container exceeds 4 GiB".to_string())
                })?;
                out.extend_from_slice(&new_size.to_be_bytes());
                out.extend_from_slice(&fourcc);
                out.extend_from_slice(&children);
            }
            _ => {
                out.extend_from_slice(&data[pos..box_end]);
            }
        }
        pos = box_end;
    }
    Ok(out)
}

#[derive(Clone, Copy)]
struct MdatShift {
    old_start: u64,
    old_end: u64,
    delta: i64,
}

fn collect_top_level_mdats(data: &[u8]) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 8 <= data.len() {
        let Some((fourcc, _, size)) = read_mp4_box_header(data, pos, data.len()) else {
            break;
        };
        if &fourcc == b"mdat" {
            out.push((pos as u64, (pos + size) as u64));
        }
        pos += size;
    }
    out
}

fn shift_for_offset(old_off: u64, shifts: &[MdatShift]) -> u64 {
    for s in shifts {
        if (s.old_start..s.old_end).contains(&old_off) {
            return (old_off as i64 + s.delta).max(0) as u64;
        }
    }
    if let Some(first) = shifts.first() {
        return (old_off as i64 + first.delta).max(0) as u64;
    }
    old_off
}

fn adjust_mp4_chunk_offsets(
    buf: &mut [u8],
    start: usize,
    end: usize,
    shifts: &[MdatShift],
    depth: usize,
) {
    if depth > 8 || shifts.is_empty() {
        return;
    }
    let mut pos = start;
    while pos + 8 <= end {
        let Some((fourcc, hdr, size)) = read_mp4_box_header(buf, pos, end) else {
            break;
        };
        let payload = pos + hdr;
        let box_end = pos + size;
        match &fourcc {
            b"moov" | b"trak" | b"mdia" | b"minf" | b"stbl" => {
                adjust_mp4_chunk_offsets(buf, payload, box_end, shifts, depth + 1);
            }
            b"stco" if payload + 8 <= box_end => {
                let count = u32::from_be_bytes([
                    buf[payload + 4],
                    buf[payload + 5],
                    buf[payload + 6],
                    buf[payload + 7],
                ]) as usize;
                for i in 0..count {
                    let off = payload + 8 + i * 4;
                    if off + 4 > box_end {
                        break;
                    }
                    let old =
                        u32::from_be_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
                            as u64;
                    let new = shift_for_offset(old, shifts).min(u32::MAX as u64) as u32;
                    buf[off..off + 4].copy_from_slice(&new.to_be_bytes());
                }
            }
            b"co64" if payload + 8 <= box_end => {
                let count = u32::from_be_bytes([
                    buf[payload + 4],
                    buf[payload + 5],
                    buf[payload + 6],
                    buf[payload + 7],
                ]) as usize;
                for i in 0..count {
                    let off = payload + 8 + i * 8;
                    if off + 8 > box_end {
                        break;
                    }
                    let old = u64::from_be_bytes([
                        buf[off],
                        buf[off + 1],
                        buf[off + 2],
                        buf[off + 3],
                        buf[off + 4],
                        buf[off + 5],
                        buf[off + 6],
                        buf[off + 7],
                    ]);
                    let new = shift_for_offset(old, shifts);
                    buf[off..off + 8].copy_from_slice(&new.to_be_bytes());
                }
            }
            _ => {}
        }
        pos = box_end;
    }
}

fn scrub_mp4(data: &[u8]) -> Result<(Vec<u8>, FileFormat, Vec<String>), BleachError> {
    let old_mdats = collect_top_level_mdats(data);
    let mut rebuilt = filter_mp4_container(data, 0, data.len(), 0)?;
    if rebuilt.len() < 12 {
        return Err(BleachError::MalformedContainer("invalid MP4 container".to_string()));
    }
    let new_mdats = collect_top_level_mdats(&rebuilt);
    let shifts: Vec<MdatShift> = old_mdats
        .iter()
        .zip(new_mdats.iter())
        .map(|(&(old_s, old_e), &(new_s, _))| MdatShift {
            old_start: old_s,
            old_end: old_e,
            delta: new_s as i64 - old_s as i64,
        })
        .collect();
    let len = rebuilt.len();
    adjust_mp4_chunk_offsets(&mut rebuilt, 0, len, &shifts, 0);
    Ok((
        rebuilt,
        FileFormat::Mp4,
        vec![
            "Losslessly rebuilt MP4/M4A stripping udta/meta/ilst/uuid/free boxes, zeroing mvhd/tkhd/mdhd timestamps, and relocating stco/co64 offsets across all mdat boxes.".to_string(),
        ],
    ))
}

mod yunet;
use bleach_core::{BleachError, sha256_hex};
use image::{Rgba, RgbaImage, imageops};
use rustface::{ImageData, create_detector_with_model, read_model};

const MODEL: &[u8] = include_bytes!("../../../models/seeta_fd_frontal_v1.0.bin");
const HASH: &str = "c4619d066ed35e84d9a8e842860b0dff567aba0cbb139881075538761db3ff5d";

struct Candidate {
    edges: [i64; 4],
    strong: bool,
}

fn refuse(reason: &str) -> BleachError {
    BleachError::DecodeError(format!("face masking refused: {reason}"))
}

pub fn mask(image: &mut RgbaImage) -> Result<String, BleachError> {
    if sha256_hex(MODEL) != HASH {
        return Err(refuse("model checksum mismatch"));
    }
    let model = read_model(MODEL).map_err(|_| refuse("invalid embedded model"))?;
    let mut detector = create_detector_with_model(model);
    detector.set_score_thresh(2.0);
    detector.set_slide_window_step(2, 2);

    // Detect exactly the visible composite we will export, including translucent edges.
    for p in image.pixels_mut() {
        let a = u32::from(p[3]);
        for c in &mut p.0[..3] {
            *c = ((u32::from(*c) * a + 255 * (255 - a) + 127) / 255) as u8;
        }
        p[3] = 255;
    }
    let (w, h) = image.dimensions();
    let long = w.max(h);
    // rustface 0.1.7 starts with 40px windows. Upsample thumbnails more
    // aggressively while bounding both magnification and scan cost.
    let target = (long * 2).clamp(384, 1280).min(long * 6);
    let scale = |n, target: u32| (u64::from(n) * u64::from(target) / u64::from(long)) as u32;
    let (sw, sh) = (scale(w, target), scale(h, target));
    if sw.min(sh) < 48 {
        return Err(refuse("too small or narrow for detector"));
    }
    let mut gray = imageops::resize(&imageops::grayscale(image), sw, sh, imageops::Triangle);
    let mut count = 0;
    let mut strong = false;
    let (nw, nh) = (scale(w, 576), scale(h, 576));
    let neural = yunet::scan(image, (nw, nh))?;
    let neural_count: usize = neural.iter().map(Vec::len).sum();
    for (turn, hits) in neural.into_iter().enumerate() {
        let (rw, rh) = gray.dimensions();
        let frontal = detector.detect(&ImageData::new(&gray, rw, rh));
        let mut candidates = Vec::new();
        for face in frontal {
            if !face.score().is_finite() {
                return Err(refuse("invalid score"));
            }
            let b = face.bbox();
            let (x, y) = (i64::from(b.x()), i64::from(b.y()));
            candidates.push((
                Candidate {
                    edges: [x, y, x + i64::from(b.width()), y + i64::from(b.height())],
                    strong: face.score() >= 3.85,
                },
                sw,
                sh,
            ));
        }
        candidates.extend(hits.into_iter().map(|hit| (hit, nw, nh)));
        for (hit, sw, sh) in candidates {
            count += 1;
            if count > 256 {
                return Err(refuse("too many candidates"));
            }
            strong |= hit.strong;
            let [mut l, mut t, mut r, mut bottom] = hit.edges;
            let (rw, rh) = if turn % 2 == 0 { (sw, sh) } else { (sh, sw) };
            // Invert clockwise quarter turns on half-open edges before scaling outwards.
            let mut width = i64::from(rw);
            for i in 0..turn {
                (l, t, r, bottom) = (t, width - r, bottom, width - l);
                width = i64::from(if i % 2 == 0 { rh } else { rw });
            }
            if l >= r || t >= bottom || r <= 0 || bottom <= 0 || l >= sw.into() || t >= sh.into() {
                return Err(refuse("invalid detection bounds"));
            }
            let expand = |low: i64, high: i64, src: u32, dst: u32| {
                let pad = (high - low + 1) / 2;
                let s = i64::from(src);
                let d = i64::from(dst);
                (
                    ((low - pad).max(0) * d / s) as u32,
                    (((high + pad).min(s) * d + s - 1) / s) as u32,
                )
            };
            let (left, right) = expand(l, r, sw, w);
            let (top, end) = expand(t, bottom, sh, h);
            for row in top..end {
                for col in left..right {
                    image.put_pixel(col, row, Rgba([0, 0, 0, 255]));
                }
            }
        }
        if turn < 3 {
            gray = imageops::rotate90(&gray);
        }
    }
    if !strong {
        return Err(refuse("no confident detection; faces may still be present"));
    }
    Ok(format!(
        "Experimental Seeta + YuNet masking v2: {count} candidate boxes ({neural_count} YuNet, including overlaps), 50% padding per side, opaque white composite, black masks. Four rotations at {sw}x{sh} and {nw}x{nh}. Can miss small, partial, tilted or profile faces. Visual review required before sharing. Metadata verification does not verify anonymity."
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bleach_core::{ScrubOptions, scrub_with_image_filter, verify_receipt_json};
    use image::{ImageEncoder, codecs::jpeg::JpegEncoder};

    fn portrait(size: u32) -> RgbaImage {
        image::load_from_memory(include_bytes!(
            "../../../experiments/face-masking/fixtures/astronaut.png"
        ))
        .unwrap()
        .resize_exact(size, size, imageops::Triangle)
        .to_rgba8()
    }

    #[test]
    fn oriented_pair_signed_png() {
        let small = portrait(256);
        let mut pair = RgbaImage::new(512, 256);
        imageops::replace(&mut pair, &small, 0, 0);
        imageops::replace(&mut pair, &imageops::rotate90(&small), 256, 0);
        let mut input = vec![];
        let mut encoder = JpegEncoder::new_with_quality(&mut input, 95);
        encoder
            .set_exif_metadata(
                b"II*\0\x08\0\0\0\x01\0\x12\x01\x03\0\x01\0\0\0\x06\0\0\0\0\0\0\0".to_vec(),
            )
            .unwrap();
        encoder
            .encode_image(&image::DynamicImage::ImageRgba8(imageops::rotate270(&pair)).to_rgb8())
            .unwrap();
        let (png, result) =
            scrub_with_image_filter(&input, ScrubOptions::default(), None, None, Some(mask))
                .unwrap();
        assert!(result.verified_clean);
        let receipt = serde_json::to_string(&result.receipt).unwrap();
        assert!(verify_receipt_json(&receipt, None).valid);
        assert!(receipt.contains("Visual review required"));
        assert!(!verify_receipt_json(&receipt.replace("YuNet", "Other"), None).valid);
        let out = image::load_from_memory_with_format(&png, image::ImageFormat::Png)
            .unwrap()
            .to_rgba8();
        assert_eq!(out.dimensions(), (512, 256));
        // Hand-marked half-open face rectangle at half scale and its clockwise copy.
        for y in 30..90 {
            for x in 85..140 {
                assert_eq!(out[(x, y)], Rgba([0, 0, 0, 255]));
                assert_eq!(out[(511 - y, x)], Rgba([0, 0, 0, 255]));
            }
        }
        let black = out.pixels().filter(|p| p.0 == [0, 0, 0, 255]).count();
        eprintln!(
            "pair black pixels {black}, outside labels {} of {}",
            black - 6600,
            512 * 256 - 6600
        );
        assert!(black < 512 * 256 / 2);
    }

    #[test]
    fn clipped_and_mirrored() {
        let crop = imageops::crop_imm(&portrait(256), 99, 0, 157, 256).to_image();
        let mut pair = RgbaImage::new(314, 256);
        imageops::replace(&mut pair, &crop, 0, 0);
        imageops::replace(&mut pair, &imageops::flip_horizontal(&crop), 157, 0);
        let note = mask(&mut pair).unwrap();
        assert!(!note.contains("(0 YuNet"));
        for y in 30..90 {
            for x in 0..41 {
                assert_eq!(pair[(x, y)], Rgba([0, 0, 0, 255]));
                assert_eq!(pair[(313 - x, y)], Rgba([0, 0, 0, 255]));
            }
        }
    }
    #[test]
    fn refuses_blank_and_evaluates_hard_cases() {
        let mut blank = RgbaImage::from_pixel(128, 128, Rgba([255, 0, 0, 0]));
        assert!(mask(&mut blank).is_err());
        assert!(blank.pixels().all(|p| p.0 == [255; 4]));
        let mut occluded = portrait(256);
        for y in 43..58 {
            for x in 85..140 {
                occluded[(x, y)] = Rgba([120, 120, 120, 255]);
            }
        }
        let mut tiny = portrait(64);
        mask(&mut tiny).unwrap();
        for y in 7..23 {
            for x in 21..35 {
                assert_eq!(tiny[(x, y)], Rgba([0, 0, 0, 255]));
            }
        }
        let mut mixed = RgbaImage::new(512, 256);
        imageops::replace(&mut mixed, &portrait(256), 0, 0);
        imageops::replace(&mut mixed, &occluded, 256, 0);
        mask(&mut occluded).unwrap();
        for y in 30..90 {
            for x in 85..140 {
                assert_eq!(occluded[(x, y)], Rgba([0, 0, 0, 255]));
            }
        }
        // Check both detectors can contribute to the same export.
        mask(&mut mixed).unwrap();
        let covered =
            (30..90).all(|y| (85..140).all(|x| mixed[(256 + x, y)] == Rgba([0, 0, 0, 255])));
        assert!(covered);
    }
}

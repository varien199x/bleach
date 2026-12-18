use super::{BleachError, Candidate, RgbaImage, imageops, refuse, sha256_hex};
use tract_onnx::prelude::tract_data::internal::bail;
use tract_onnx::prelude::*;

const MODEL: &[u8] = include_bytes!("../../../../models/face_detection_yunet_2023mar.onnx");
const HASH: &str = "8f2383e4dd3cfbb4553ea8718107fc0423210dc964f9f4280604804ed2552fa4";
const SIDE: usize = 640;

pub(super) fn scan(
    image: &RgbaImage,
    size: (u32, u32),
) -> Result<[Vec<Candidate>; 4], BleachError> {
    if sha256_hex(MODEL) != HASH {
        return Err(refuse("YuNet checksum mismatch"));
    }
    infer(image, size).map_err(|err| refuse(&format!("YuNet inference failed: {err}")))
}

fn infer(image: &RgbaImage, size: (u32, u32)) -> TractResult<[Vec<Candidate>; 4]> {
    let model = tract_onnx::onnx()
        .model_for_read(&mut &MODEL[..])?
        .into_optimized()?
        .into_runnable()?;
    // Center on a fixed canvas with context beyond each edge for clipped faces.
    let mut frame = imageops::resize(image, size.0, size.1, imageops::Triangle);
    let mut results = [const { Vec::new() }; 4];
    for (turn, hits) in results.iter_mut().enumerate() {
        let (fw, fh) = frame.dimensions();
        let (dx, dy) = ((SIDE - fw as usize) / 2, (SIDE - fh as usize) / 2);
        let mut input = tract_ndarray::Array4::<f32>::zeros((1, 3, SIDE, SIDE));
        for (x, y, p) in frame.enumerate_pixels() {
            for c in 0..3 {
                input[[0, c, y as usize + dy, x as usize + dx]] = f32::from(p[2 - c]);
            }
        }
        let output = model.run(tvec!(input.into_tensor().into()))?;
        // Pinned graph order: class, objectness, box, landmarks, each at 3 strides.
        // Keep overlapping predictions to avoid suppressing adjacent faces.
        for (level, stride) in [8, 16, 32].into_iter().enumerate() {
            let cols = SIDE / stride;
            let cls = output[level].as_slice::<f32>()?;
            let obj = output[level + 3].as_slice::<f32>()?;
            let boxes = output[level + 6].as_slice::<f32>()?;
            if cls.len() != cols * cols || obj.len() != cls.len() || boxes.len() != 4 * cls.len() {
                bail!("unexpected output dimensions");
            }
            for (i, b) in boxes.chunks_exact(4).enumerate() {
                if !cls[i].is_finite() || !obj[i].is_finite() || !b.iter().all(|v| v.is_finite()) {
                    bail!("nonfinite prediction");
                }
                let score = (cls[i].clamp(0., 1.) * obj[i].clamp(0., 1.)).sqrt();
                if score < 0.35 {
                    continue;
                }
                let s = stride as f32;
                let x = (i % cols) as f32 * s + b[0] * s - dx as f32;
                let y = (i / cols) as f32 * s + b[1] * s - dy as f32;
                let (a, d) = (b[2].exp() * s / 2., b[3].exp() * s / 2.);
                if !(x.abs() <= 1280.
                    && y.abs() <= 1280.
                    && 0.0 < a
                    && a <= 640.
                    && 0.0 < d
                    && d <= 640.)
                    || hits.len() >= 256
                {
                    bail!("unreliable boxes");
                }
                hits.push(Candidate {
                    edges: [
                        (x - a).floor() as i64,
                        (y - d).floor() as i64,
                        (x + a).ceil() as i64,
                        (y + d).ceil() as i64,
                    ],
                    strong: score >= 0.8,
                });
            }
        }
        if turn < 3 {
            frame = imageops::rotate90(&frame);
        }
    }
    Ok(results)
}

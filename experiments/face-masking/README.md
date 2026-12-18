# Offline face-masking experiment: colleague handoff

Status: suitable for code review and further experiments, NOT unattended anonymization.
This is an opt-in native CLI feature, not part of the browser/WASM UI. The existing
metadata sanitizer does not certify that a person is unidentifiable.

## Build, test, try

From the repository root, with a current stable Rust toolchain:

```sh
cargo test --locked -p bleach-cli -p bleach-core
cargo build --locked --release -p bleach-cli
mkdir -p experiments/face-masking/sample-eval/smoke
./target/release/bleach scrub experiments/face-masking/fixtures/astronaut.png \
  --mask-faces \
  --out experiments/face-masking/sample-eval/smoke/masked.png \
  --receipt experiments/face-masking/sample-eval/smoke/receipt.json
./target/release/bleach receipt --verify experiments/face-masking/sample-eval/smoke/receipt.json
```

Use fresh output paths: the existing single-file CLI overwrites explicitly named
outputs. Review the exported PNG itself, not just the receipt or detection count.
Cargo needs network access on the first dependency fetch; add `--offline` once
cached. Image processing uses embedded models with no runtime downloads or services.
The CLI/core test suite passed on native macOS for this handoff; browser and
cross-platform release validation are not included in that check.

Supported inputs are PNG, JPEG, WebP and TIFF. Output is always PNG. `--mask-faces`
conflicts with `--batch`, `--jpeg` and `--uniform-encoder`. Unsupported input,
invalid models/bounds, excessive candidates, very narrow images, and no confident
detection refuse the export. Tests check that ordinary refusal paths create neither
an output nor a receipt. This is not a guarantee that all faces are detected:
one confident face (or false positive) can permit an export with other faces missed.
Exit 0 and `verified_clean` concern metadata findings, NOT face coverage.

## Implementation map

- `crates/bleach-cli/src/faces.rs`: white alpha composite; Seeta cascade;
  four quarter-turns; inverse half-open coordinate transforms; outward rounding;
  50% padding on each side; opaque black pixel replacement.
- `crates/bleach-cli/src/faces/yunet.rs`: CPU ONNX inference via pinned
  `tract-onnx =0.22.1`; four BGR inputs on a centered 640-square canvas with a
  576px long side. Keep overlapping boxes and weak predictions from 0.35;
  require at least one YuNet score >=0.8 or Seeta score >=3.85. Cap raw candidates
  at 256 across both detectors. Candidate counts include duplicates, not people.
- `crates/bleach-core/src/lib.rs` and `image_forensics.rs`: optional fallible image
  filter after EXIF orientation and optional PRNU perturbation, before fresh PNG
  encoding. The note and resulting output hash are covered by the signed receipt.
  Calls without a filter retain their previous behavior. Detector dependencies
  remain CLI-only; the core filter hook does not add a browser face-masking control.
- `crates/bleach-cli/src/main.rs`: flag validation, output naming and review warning.
- Detector tests cover rotated EXIF JPEG pairs, clipped/mirrored faces, thumbnails,
  eye occlusion, mixed images, transparent blank refusal and signed-note tampering.
  CLI integration additionally checks decoded mask pixels, PNG output, receipt
  verification/hash binding, conflicting flags and no-file refusal paths.

Both model byte arrays are checksum-verified before use. Model parsing/optimization
currently runs per image; this is an experiment rather than an optimized batch engine.

## Recorded evaluation, not a population benchmark

The earlier local evaluation labeled 23 visible face/cheek/ear rectangles in three
public meeting photographs. A rectangle is missed if ANY labeled pixel is not
opaque black in decoded output. Pure backs of heads and printed wall faces were
excluded. Coverage can come from incidental overlapping masks and is not detector
recall. The measurements below are retained experiment results, not a new benchmark
run for this handoff.

| Scene | Seeta-only misses | Combined misses | Seeta outside-label black | Combined outside-label black |
|---|---:|---:|---:|---:|
| Staff | 5/8 | 2/8 | 5.16% | 9.02% |
| Discussion group | 8/11 | 2/11 | 9.92% | 17.37% |
| Work | 1/4 | 0/4 | 4.01% | 9.41% |

Four fragments remain exposed: staff labels 4 and 6, discussion-group labels 2 and
6 (one-based order in `assess_profiles.py`). Large incidental masks are also present.
Outside-label black is an upper bound on excess masking, including original black
pixels. Recorded combined runtimes were 2.8–4.2 seconds/image on the earlier machine;
these are not portable performance promises.

`assess_profiles.py` contains the manual half-open rectangles and checks input/output
hashes against receipts. It requires Pillow with `getbbox(alpha_only=False)` support.
The local sample folder is intentionally ignored and is NOT included in the handoff:
therefore a fresh clone can run the astronaut tests but cannot reproduce the meeting
table without reconstructing the exact local resized inputs and baseline outputs.
Do not apply the coordinates to different image sizes or revisions.

Source/credit for the earlier meeting scenes:

- [Staff meeting](https://commons.wikimedia.org/wiki/File:Staff_meeting.jpg),
  Robert Scoble, [CC BY 2.0](https://creativecommons.org/licenses/by/2.0/).
- [People in small discussion group meeting](https://commons.wikimedia.org/wiki/File:People_in_small_discussion_group_meeting.jpg),
  Harless Todd, U.S. Fish and Wildlife Service, public domain.
- [Work Meeting](https://commons.wikimedia.org/wiki/File:Work_Meeting.jpg),
  Amtec Photos, [CC BY 2.0](https://creativecommons.org/licenses/by/2.0/).

## Bundled assets and attribution

All three bundled assets were compared byte-for-byte by SHA-256 with their upstream
copies during handoff preparation. Retain the model notices when redistributing
source, and include them in documentation/materials accompanying binary distributions.
The project's MIT license does not replace these notices.

| Repository asset | Source and terms | SHA-256 |
|---|---|---|
| `models/seeta_fd_frontal_v1.0.bin` | [SeetaFace Detection model](https://github.com/seetaface/SeetaFaceEngine/tree/master/FaceDetection/model), also distributed with rustface 0.1.7. [Detection documentation](https://github.com/seetaface/SeetaFaceEngine/blob/master/FaceDetection/README.md) describes the open-source model and BSD-2-Clause release. Notice: `models/LICENSE-rustface`. | `c4619d066ed35e84d9a8e842860b0dff567aba0cbb139881075538761db3ff5d` |
| `models/face_detection_yunet_2023mar.onnx` | [OpenCV Zoo YuNet](https://github.com/opencv/opencv_zoo/tree/main/models/face_detection_yunet), MIT; notice: `models/LICENSE-yunet`. | `8f2383e4dd3cfbb4553ea8718107fc0423210dc964f9f4280604804ed2552fa4` |
| `experiments/face-masking/fixtures/astronaut.png` | [scikit-image v0.25.2](https://github.com/scikit-image/scikit-image/blob/v0.25.2/skimage/data/astronaut.png); NASA photograph of Eileen Collins, public domain per [scikit-image attribution](https://scikit-image.org/docs/stable/api/skimage.data.html#skimage.data.astronaut). No endorsement implied. | `88431cd9653ccd539741b555fb0a46b61558b301d4110412b5bc28b5e3ea6cb5` |

## Useful next work for a reviewing agent

1. Prioritize the remaining profile/rear-fragment misses. Evaluate redistribution-cleared
   whole-head models and overlapping tiles for tiny faces; do not just lower thresholds
   against this small set and call it safe.
2. Add manual mask correction/review before considering unattended or batch workflows.
3. Build a reproducible, rights-cleared evaluation set with diverse profiles, groups,
   occlusion, skin tones, arbitrary tilt, alpha and all EXIF orientations; report misses
   separately from overmasking and refusals. One astronaut plus transforms is not enough.
4. Review hand-decoded YuNet tensors, coordinate inversion, candidate limits and false
   positives. Test all quarter-turns and mirrored EXIF orientations independently.
5. Assess caching inference plans and target-platform cost. Browser support needs its
   own latency, memory, dependency and offline-security validation before exposing a UI.
6. If packaging binaries, ensure both model notices travel with the release artifacts.

Do not claim receipt validity, a nonzero box count, or metadata cleanliness proves
anonymity. Small, partial, tilted and rear-facing features, printed faces, pets,
clothing, tattoos, backgrounds and context can remain identifying.

use bleach_core::demo::{generate_demo_docx, generate_demo_image};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("bleach-cli-test-{label}-{pid}-{id}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn bleach_bin() -> &'static str {
    env!("CARGO_BIN_EXE_bleach")
}

#[test]
fn cli_face_masks_png_receipt_and_refusals() {
    let dir = TempDir::new("face-masks");
    let input = dir.path().join("portrait.png");
    let output = dir.path().join("masked.png");
    let receipt = dir.path().join("masked.json");
    fs::write(
        &input,
        include_bytes!("../../../experiments/face-masking/fixtures/astronaut.png"),
    )
    .unwrap();
    let scrub = Command::new(bleach_bin())
        .arg("scrub")
        .arg(&input)
        .arg("--mask-faces")
        .arg("--out")
        .arg(&output)
        .arg("--receipt")
        .arg(&receipt)
        .output()
        .unwrap();
    assert!(
        scrub.status.success(),
        "{}",
        String::from_utf8_lossy(&scrub.stderr)
    );
    assert!(String::from_utf8_lossy(&scrub.stdout).contains("REVIEW REQUIRED"));
    assert!(String::from_utf8_lossy(&scrub.stderr).contains("Visual review required"));
    let bytes = fs::read(&output).unwrap();
    assert_eq!(
        image::guess_format(&bytes).unwrap(),
        image::ImageFormat::Png
    );
    let decoded = image::load_from_memory(&bytes).unwrap().to_rgba8();
    for y in 60..180 {
        for x in 170..280 {
            assert_eq!(decoded[(x, y)], image::Rgba([0, 0, 0, 255]));
        }
    }
    let signed: Value = serde_json::from_slice(&fs::read(&receipt).unwrap()).unwrap();
    assert_eq!(signed["output_sha256"], bleach_core::sha256_hex(&bytes));
    let verify = Command::new(bleach_bin())
        .args(["receipt", "--verify"])
        .arg(&receipt)
        .output()
        .unwrap();
    assert!(verify.status.success());

    let refused = dir.path().join("refused.png");
    let refused_receipt = dir.path().join("refused.json");
    for flag in ["--batch", "--jpeg", "--uniform-encoder"] {
        let result = Command::new(bleach_bin())
            .arg("scrub")
            .arg(&input)
            .args(["--mask-faces", flag, "--out"])
            .arg(&refused)
            .arg("--receipt")
            .arg(&refused_receipt)
            .output()
            .unwrap();
        assert!(!result.status.success());
        assert!(!refused.exists());
        assert!(!refused_receipt.exists());
    }
    let wrong_extension = dir.path().join("refused.jpg");
    let result = Command::new(bleach_bin())
        .arg("scrub")
        .arg(&input)
        .args(["--mask-faces", "--out"])
        .arg(&wrong_extension)
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(!wrong_extension.exists());

    let blank = dir.path().join("blank.png");
    image::RgbaImage::from_pixel(128, 128, image::Rgba([255; 4]))
        .save(&blank)
        .unwrap();
    let text = dir.path().join("not-an-image.txt");
    fs::write(&text, b"Not an image").unwrap();
    for source in [&blank, &text] {
        let result = Command::new(bleach_bin())
            .arg("scrub")
            .arg(source)
            .args(["--mask-faces", "--out"])
            .arg(&refused)
            .arg("--receipt")
            .arg(&refused_receipt)
            .output()
            .unwrap();
        assert!(!result.status.success());
        assert!(!refused.exists());
        assert!(!refused_receipt.exists());
    }
}

#[test]
fn cli_receipt_sign_verify_and_tamper_exit_codes() {
    let dir = TempDir::new("receipt");
    let input = dir.path().join("sample.jpg");
    let out = dir.path().join("sample-clean.jpg");
    let receipt_path = dir.path().join("sample.receipt.json");
    let key_path = dir.path().join("ed25519.key");

    fs::write(&input, generate_demo_image()).expect("write demo jpg");
    // 64-char hex Ed25519 seed
    fs::write(
        &key_path,
        "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff",
    )
    .expect("write key");

    let scrub = Command::new(bleach_bin())
        .args([
            "scrub",
            input.to_str().unwrap(),
            "-o",
            out.to_str().unwrap(),
            "--jpeg",
            "--uniform-encoder",
            "--receipt",
            receipt_path.to_str().unwrap(),
            "--receipt-key",
            key_path.to_str().unwrap(),
        ])
        .output()
        .expect("run bleach scrub");
    assert!(
        scrub.status.success(),
        "bleach scrub failed: {}",
        String::from_utf8_lossy(&scrub.stderr)
    );

    // Verify valid receipt -> exit 0
    let verify_ok = Command::new(bleach_bin())
        .args(["receipt", "--verify", receipt_path.to_str().unwrap(), "--json"])
        .output()
        .expect("run bleach receipt --verify");
    assert!(
        verify_ok.status.success(),
        "valid receipt must exit 0: {}",
        String::from_utf8_lossy(&verify_ok.stderr)
    );
    let v_json: Value = serde_json::from_slice(&verify_ok.stdout).expect("parse verify json");
    assert_eq!(v_json["valid"], Value::Bool(true));
    assert_eq!(v_json["key_mode"], Value::String("configured".to_string()));

    // Tamper 1 byte of output_sha256 -> exit 1
    let mut receipt_val: Value =
        serde_json::from_slice(&fs::read(&receipt_path).unwrap()).expect("read receipt");
    let orig_sha = receipt_val["output_sha256"].as_str().unwrap().to_string();
    let flipped = if orig_sha.starts_with('0') { '1' } else { '0' };
    receipt_val["output_sha256"] = Value::String(format!("{flipped}{}", &orig_sha[1..]));
    let tampered_path = dir.path().join("tampered.receipt.json");
    fs::write(&tampered_path, serde_json::to_vec_pretty(&receipt_val).unwrap()).unwrap();

    let verify_bad = Command::new(bleach_bin())
        .args(["receipt", "--verify", tampered_path.to_str().unwrap()])
        .output()
        .expect("run bleach receipt --verify tampered");
    assert!(
        !verify_bad.status.success(),
        "tampered receipt must exit non-zero"
    );

    // Ephemeral key path (no --receipt-key) -> still verifies against embedded public_key_b64
    let eph_receipt = dir.path().join("ephemeral.receipt.json");
    let eph_out = dir.path().join("ephemeral-clean.jpg");
    let eph_scrub = Command::new(bleach_bin())
        .args([
            "scrub",
            input.to_str().unwrap(),
            "-o",
            eph_out.to_str().unwrap(),
            "--receipt",
            eph_receipt.to_str().unwrap(),
        ])
        .output()
        .expect("run ephemeral scrub");
    assert!(eph_scrub.status.success());

    let eph_verify = Command::new(bleach_bin())
        .args(["receipt", "--verify", eph_receipt.to_str().unwrap(), "--json"])
        .output()
        .expect("verify ephemeral receipt");
    assert!(eph_verify.status.success());
    let eph_json: Value = serde_json::from_slice(&eph_verify.stdout).unwrap();
    assert_eq!(eph_json["valid"], Value::Bool(true));
    assert_eq!(eph_json["key_mode"], Value::String("ephemeral".to_string()));
}

#[test]
fn cli_batch_collision_dedupe_determinism_and_recursion_depth_cap() {
    let dir = TempDir::new("batch");
    let in_dir = dir.path().join("in");
    let out1 = dir.path().join("out1");
    let out2 = dir.path().join("out2");
    let out_rec = dir.path().join("out_rec");
    let key_path = dir.path().join("batch.key");
    fs::create_dir_all(&in_dir).unwrap();
    fs::write(
        &key_path,
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    )
    .unwrap();

    // Top-level files (inserted unsorted to verify sorted determinism)
    fs::write(in_dir.join("z_doc.docx"), generate_demo_docx()).unwrap();
    fs::write(in_dir.join("a_pic.jpg"), generate_demo_image()).unwrap();
    fs::write(
        in_dir.join("unsupported.heic"),
        b"\x00\x00\x00\x18ftypheic\x00\x00\x00\x00",
    )
    .unwrap();

    // Nested subdirectories: depth 1 (inside cap) and depth 5 (exceeds MAX_BATCH_RECURSION_DEPTH = 4)
    let d1 = in_dir.join("d1");
    let d5 = in_dir.join("d1").join("d2").join("d3").join("d4").join("d5");
    fs::create_dir_all(&d5).unwrap();
    fs::write(d1.join("sub_ok.docx"), generate_demo_docx()).unwrap();
    fs::write(d5.join("too_deep.docx"), generate_demo_docx()).unwrap();

    // 1. Default non-recursive run twice -> byte-identical receipts
    let r1_path = dir.path().join("batch1.receipt.json");
    let r2_path = dir.path().join("batch2.receipt.json");
    for (out_dir, r_path) in [(&out1, &r1_path), (&out2, &r2_path)] {
        let cmd = Command::new(bleach_bin())
            .args([
                "scrub",
                in_dir.to_str().unwrap(),
                "--batch",
                "-o",
                out_dir.to_str().unwrap(),
                "--jpeg",
                "--uniform-encoder",
                "--receipt",
                r_path.to_str().unwrap(),
                "--receipt-key",
                key_path.to_str().unwrap(),
            ])
            .output()
            .expect("run batch scrub");
        assert!(
            cmd.status.success(),
            "batch scrub failed: {}",
            String::from_utf8_lossy(&cmd.stderr)
        );
    }

    let b1 = fs::read(&r1_path).unwrap();
    let b2 = fs::read(&r2_path).unwrap();
    assert_eq!(
        b1, b2,
        "deterministic batch runs with fixed key + --uniform-encoder must produce byte-identical receipts"
    );

    let bundle: Value = serde_json::from_slice(&b1).unwrap();
    assert_eq!(bundle["schema"], "bleach.batch-receipt.v2");
    assert_eq!(bundle["receipts"].as_array().unwrap().len(), 2);
    // Non-recursive skips d1 directory and unsupported.heic; skipped_entries must contain basenames only (no path separators!)
    let skipped = bundle["skipped_entries"].as_array().unwrap();
    assert!(skipped.iter().any(|s| s["basename"] == "unsupported.heic"));
    assert!(skipped.iter().any(|s| s["basename"] == "d1"));
    for s in skipped {
        let name = s["basename"].as_str().unwrap();
        assert!(!name.contains('/') && !name.contains('\\'), "path leaked in skipped_entries: {name}");
    }

    // 2. Collision test: pre-existing file in out_dir must NOT be overwritten; deduped to `-1`
    let sentinel = b"DO-NOT-OVERWRITE-ME";
    fs::write(out1.join("a_pic-bleach.jpg"), sentinel).unwrap();
    let r_col_path = dir.path().join("collision.receipt.json");
    let cmd_col = Command::new(bleach_bin())
        .args([
            "scrub",
            in_dir.to_str().unwrap(),
            "--batch",
            "-o",
            out1.to_str().unwrap(),
            "--jpeg",
            "--uniform-encoder",
            "--receipt",
            r_col_path.to_str().unwrap(),
        ])
        .output()
        .expect("run collision batch");
    assert!(cmd_col.status.success());
    assert_eq!(
        fs::read(out1.join("a_pic-bleach.jpg")).unwrap(),
        sentinel,
        "existing file must never be overwritten"
    );
    assert!(
        out1.join("a_pic-bleach-1.jpg").exists(),
        "collision must produce -1 deduped output"
    );
    let col_bundle: Value = serde_json::from_slice(&fs::read(&r_col_path).unwrap()).unwrap();
    assert!(
        col_bundle["receipts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["output_filename"] == "a_pic-bleach-1.jpg")
    );

    // 3. Recursive run: processes d1/sub_ok.docx (depth 1) and skips d5 (depth > 4)
    let r_rec_path = dir.path().join("recursive.receipt.json");
    let cmd_rec = Command::new(bleach_bin())
        .args([
            "scrub",
            in_dir.to_str().unwrap(),
            "--batch",
            "--recursive",
            "-o",
            out_rec.to_str().unwrap(),
            "--jpeg",
            "--uniform-encoder",
            "--receipt",
            r_rec_path.to_str().unwrap(),
        ])
        .output()
        .expect("run recursive batch");
    assert!(cmd_rec.status.success());
    let rec_bundle: Value = serde_json::from_slice(&fs::read(&r_rec_path).unwrap()).unwrap();
    assert_eq!(
        rec_bundle["receipts"].as_array().unwrap().len(),
        3,
        "expected a_pic + z_doc + d1/sub_ok (3), NOT d5/too_deep"
    );
    assert!(
        rec_bundle["skipped_entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["reason"].as_str().unwrap_or("").contains("recursion depth"))
    );
}

#[test]
fn cli_batch_symlink_policy_skip_by_default_and_follow_opt_in() {
    let dir = TempDir::new("symlink");
    let in_dir = dir.path().join("in");
    let target_dir = dir.path().join("outside");
    let out_skip = dir.path().join("out_skip");
    let out_follow = dir.path().join("out_follow");
    fs::create_dir_all(&in_dir).unwrap();
    fs::create_dir_all(&target_dir).unwrap();

    let real_file = target_dir.join("linked.docx");
    fs::write(&real_file, generate_demo_docx()).unwrap();
    let link_path = in_dir.join("link.docx");

    #[cfg(unix)]
    let link_res = std::os::unix::fs::symlink(&real_file, &link_path);
    #[cfg(windows)]
    let link_res = std::os::windows::fs::symlink_file(&real_file, &link_path);

    if let Err(e) = link_res {
        // Windows without Developer Mode / SeCreateSymbolicLinkPrivilege returns OS error 1314.
        // Do not fail spuriously on unprivileged Windows hosts; test still runs on Linux/macOS CI.
        eprintln!("skipping symlink OS check (host lacks symlink privilege: {e})");
        return;
    }

    // Default: symlink MUST be skipped
    let r_skip = dir.path().join("skip.receipt.json");
    let cmd_skip = Command::new(bleach_bin())
        .args([
            "scrub",
            in_dir.to_str().unwrap(),
            "--batch",
            "-o",
            out_skip.to_str().unwrap(),
            "--receipt",
            r_skip.to_str().unwrap(),
        ])
        .output()
        .expect("run batch skip symlink");
    assert!(cmd_skip.status.success());
    let skip_bundle: Value = serde_json::from_slice(&fs::read(&r_skip).unwrap()).unwrap();
    assert_eq!(skip_bundle["receipts"].as_array().unwrap().len(), 0);
    assert!(
        skip_bundle["skipped_entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["basename"] == "link.docx" && s["reason"].as_str().unwrap_or("").contains("symlink"))
    );

    // With --follow-links: symlink IS processed
    let r_follow = dir.path().join("follow.receipt.json");
    let cmd_follow = Command::new(bleach_bin())
        .args([
            "scrub",
            in_dir.to_str().unwrap(),
            "--batch",
            "--follow-links",
            "-o",
            out_follow.to_str().unwrap(),
            "--receipt",
            r_follow.to_str().unwrap(),
        ])
        .output()
        .expect("run batch follow symlink");
    assert!(cmd_follow.status.success());
    let follow_bundle: Value = serde_json::from_slice(&fs::read(&r_follow).unwrap()).unwrap();
    assert_eq!(follow_bundle["receipts"].as_array().unwrap().len(), 1);
}

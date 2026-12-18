mod faces;

use bleach_core::demo::{
    generate_demo_audio, generate_demo_docx, generate_demo_image, generate_demo_pdf,
    generate_demo_text,
};
use bleach_core::text::inspect_and_scrub_text;
use bleach_core::{
    BATCH_RECEIPT_SCHEMA_V2, BatchReceiptBundle, ScrubOptions, Severity, SkippedEntry,
    build_commit_str, compute_batch_manifest_sha256, inspect_file, parse_ed25519_secret_key,
    sanitize_filename, scrub_file_with_key, verify_receipt_json,
};
use clap::{Parser, Subcommand, ValueEnum};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const MAX_BATCH_RECURSION_DEPTH: usize = 4;

#[derive(Parser)]
#[command(
    name = "bleach",
    version,
    about = "Offline zero-network forensic X-ray and sterile file/text rebuilder"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Inspect a file and report all invisible tracking artifacts & metadata
    Inspect {
        /// Path to PNG, JPEG, WebP, TIFF, PDF, DOCX, XLSX, PPTX, WAV, MP3, FLAC, or MP4/M4A file
        file: PathBuf,
        /// Output full forensic JSON report
        #[arg(long)]
        json: bool,
    },
    /// Rebuild a sterile copy of a file (or directory with --batch) and verify 0 surviving artifacts
    #[command(
        after_help = "BATCH & INTERRUPT SEMANTICS:\n  Entries are processed in deterministic sorted order. Symlinks are skipped unless --follow-links\n  is passed, and traversal is non-recursive unless --recursive (max depth 4) is passed. Existing\n  files in --out are never overwritten (deduped with -1, -2 suffixes). Interrupting with Ctrl-C\n  leaves already-written clean files intact and omits the final batch receipt manifest."
    )]
    Scrub {
        /// Input file path (or directory when --batch is set)
        file: PathBuf,
        /// Output file path (or output directory when --batch is set)
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Process all supported files inside the given directory (non-recursive unless --recursive)
        #[arg(long)]
        batch: bool,
        /// Batch mode: recurse into subdirectories up to depth 4 (off by default)
        #[arg(long)]
        recursive: bool,
        /// Batch mode: follow symlinks (skipped by default for safety)
        #[arg(long)]
        follow_links: bool,
        /// Write an Ed25519-signed JSON receipt (`bleach.receipt.v2` or batch bundle) to this path
        #[arg(long)]
        receipt: Option<PathBuf>,
        /// Path to a 32-byte Ed25519 secret key (raw, hex, or base64) for receipt signing (ephemeral CSPRNG key if omitted)
        #[arg(long)]
        receipt_key: Option<PathBuf>,
        /// Images: apply CSPRNG-seeded ±2 LSB perturbation to disrupt PRNU/perceptual hashes
        #[arg(long)]
        prnu: bool,
        /// Images: force JPEG output
        #[arg(long)]
        jpeg: bool,
        /// Experimental Seeta + YuNet face masks, opaque PNG only. Can miss faces. Review every output.
        #[arg(long, conflicts_with_all = ["batch", "jpeg", "uniform_encoder"])]
        mask_faces: bool,
        /// Images: force deterministic JPEG quality 92 instead of CSPRNG-jittered quality (85–97)
        #[arg(long)]
        uniform_encoder: bool,
        /// PDFs: nuclear flatten into minimal single-revision Helvetica PDF
        #[arg(long)]
        nuclear: bool,
        /// Output full verification JSON report
        #[arg(long)]
        json: bool,
    },
    /// Verify a tamper-evident Ed25519 scrub receipt (`bleach.receipt.v2`)
    Receipt {
        /// Path to receipt JSON file to verify
        #[arg(long)]
        verify: PathBuf,
        /// Optional expected base64 Ed25519 public key to pin identity (otherwise verifies against embedded public_key_b64)
        #[arg(long)]
        pubkey: Option<String>,
        /// Print verification result as JSON
        #[arg(long)]
        json: bool,
    },
    /// Inspect or sterilize text (from file or inline argument)
    Text {
        /// File path or inline text string
        input: String,
        /// Print only the sterile text output
        #[arg(long)]
        sterile_only: bool,
        /// Output full forensic JSON report
        #[arg(long)]
        json: bool,
    },
    /// Generate a local booby-trapped sample file for testing
    Demo {
        #[arg(long, value_enum, default_value_t = DemoKind::Image)]
        kind: DemoKind,
        /// Output file path
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum DemoKind {
    Text,
    Image,
    Pdf,
    Docx,
    Audio,
}

fn severity_tag(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "CRIT",
        Severity::Warning => "WARN",
        Severity::Info => "INFO",
    }
}

fn load_receipt_key(path: Option<&Path>) -> Result<Option<[u8; 32]>, String> {
    let Some(p) = path else {
        return Ok(None);
    };
    let raw = fs::read(p).map_err(|e| format!("failed to read receipt key {}: {e}", p.display()))?;
    let seed = parse_ed25519_secret_key(&raw).map_err(|e| e.to_string())?;
    Ok(Some(seed))
}

fn dedupe_output_path(out_dir: &Path, clean_filename: &str) -> (PathBuf, String) {
    let candidate = out_dir.join(clean_filename);
    if !candidate.exists() {
        return (candidate, clean_filename.to_string());
    }
    let (stem, ext) = match clean_filename.rfind('.') {
        Some(idx) if idx > 0 => (&clean_filename[..idx], &clean_filename[idx..]),
        _ => (clean_filename, ""),
    };
    for n in 1u32..=10_000 {
        let name = format!("{stem}-{n}{ext}");
        let path = out_dir.join(&name);
        if !path.exists() {
            return (path, name);
        }
    }
    (candidate, clean_filename.to_string())
}

fn collect_batch_files(
    dir: &Path,
    recursive: bool,
    follow_links: bool,
    depth: usize,
    files: &mut Vec<PathBuf>,
    skipped: &mut Vec<SkippedEntry>,
) -> Result<(), String> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| format!("failed to read directory {}: {e}", dir.display()))?
        .filter_map(|res| res.ok().map(|e| e.path()))
        .collect();
    entries.sort();

    for path in entries {
        let basename = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown")
            .to_string();

        let sym_meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) => {
                let reason = if e.kind() == ErrorKind::PermissionDenied {
                    "permission_denied".to_string()
                } else {
                    format!("io_error: {e}")
                };
                skipped.push(SkippedEntry { basename, reason });
                continue;
            }
        };

        if sym_meta.file_type().is_symlink() && !follow_links {
            skipped.push(SkippedEntry {
                basename,
                reason: "symlink_skipped".to_string(),
            });
            continue;
        }

        let target_meta = if sym_meta.file_type().is_symlink() {
            match fs::metadata(&path) {
                Ok(m) => m,
                Err(e) => {
                    skipped.push(SkippedEntry {
                        basename,
                        reason: format!("broken_symlink: {e}"),
                    });
                    continue;
                }
            }
        } else {
            sym_meta
        };

        if target_meta.is_dir() {
            if recursive {
                if depth < MAX_BATCH_RECURSION_DEPTH {
                    collect_batch_files(&path, recursive, follow_links, depth + 1, files, skipped)?;
                } else {
                    skipped.push(SkippedEntry {
                        basename,
                        reason: format!("recursion depth cap ({MAX_BATCH_RECURSION_DEPTH}) exceeded"),
                    });
                }
            } else {
                skipped.push(SkippedEntry {
                    basename,
                    reason: "directory_skipped_non_recursive".to_string(),
                });
            }
            continue;
        }
        if target_meta.is_file() {
            files.push(path);
        }
    }
    Ok(())
}

/// Returns ExitCode::SUCCESS (0) when verified clean, ExitCode::from(2) when residual findings remain.
fn run(cli: Cli) -> Result<ExitCode, String> {
    match cli.command {
        Commands::Inspect { file, json } => {
            let bytes =
                fs::read(&file).map_err(|e| format!("failed to read {}: {e}", file.display()))?;
            let report = inspect_file(&bytes).map_err(|e| e.to_string())?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
                return Ok(ExitCode::SUCCESS);
            }
            println!(
                "BLEACH X-RAY | {} | {} bytes | sha256:{}",
                report.mime,
                report.byte_size,
                &report.sha256_hex[..16]
            );
            println!(
                "Findings: {} critical, {} warning, {} info | Entropy: {:.3} b/B",
                report.critical_count,
                report.warning_count,
                report.info_count,
                report.entropy.overall_shannon
            );
            for f in &report.findings {
                println!(
                    "  [{}] @0x{:06x} (+{}B) [{}] {} — {}",
                    severity_tag(f.severity),
                    f.offset,
                    f.length,
                    f.category,
                    f.title,
                    f.detail
                );
            }
            for p in &report.decoded_payloads {
                println!(
                    "  [DECODED:{}] @0x{:06x} => {}",
                    p.scheme, p.offset, p.decoded_text
                );
            }
            if let Some(ref prov) = report.provenance {
                println!(
                    "Kinematics: {:?} ({}/100) — {}",
                    prov.classification, prov.automation_score, prov.summary
                );
                for s in &prov.signals {
                    let sign = if s.weight >= 0 { "+" } else { "" };
                    println!(
                        "  [{}{}] [{}] {} — {}",
                        sign, s.weight, s.id, s.title, s.evidence
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Scrub {
            file,
            out,
            batch,
            recursive,
            follow_links,
            receipt,
            receipt_key,
            prnu,
            jpeg,
            mask_faces,
            uniform_encoder,
            nuclear,
            json,
        } => {
            let opts = ScrubOptions {
                prnu_perturbation: prnu,
                prefer_jpeg: jpeg,
                uniform_encoder,
                pdf_nuclear_flatten: nuclear,
            };
            let secret_key = load_receipt_key(receipt_key.as_deref())?;

            if batch {
                if !file.is_dir() {
                    return Err(format!("--batch requires a directory, got {}", file.display()));
                }
                let out_dir = out.unwrap_or_else(|| file.join("bleach-clean"));
                fs::create_dir_all(&out_dir)
                    .map_err(|e| format!("failed to create {}: {e}", out_dir.display()))?;

                let mut files = Vec::new();
                let mut skipped_entries = Vec::new();
                collect_batch_files(
                    &file,
                    recursive,
                    follow_links,
                    0,
                    &mut files,
                    &mut skipped_entries,
                )?;
                files.sort();

                let mut receipts = Vec::new();
                let mut any_residual = false;

                for path in files {
                    let basename = path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("file")
                        .to_string();

                    let bytes = match fs::read(&path) {
                        Ok(b) => b,
                        Err(e) => {
                            let reason = if e.kind() == ErrorKind::PermissionDenied {
                                "permission_denied".to_string()
                            } else {
                                format!("io_error: {e}")
                            };
                            if !json {
                                eprintln!("[SKIP] {basename} — {reason}");
                            }
                            skipped_entries.push(SkippedEntry { basename, reason });
                            continue;
                        }
                    };

                    // Pre-determine deduped output filename so receipt records exact final basename
                    let pre_fmt = bleach_core::detect_format(&bytes);
                    let tentative_ext = if opts.prefer_jpeg && pre_fmt.category() == "image" {
                        "jpg"
                    } else if matches!(pre_fmt, bleach_core::FileFormat::Webp | bleach_core::FileFormat::Tiff) {
                        "png"
                    } else {
                        pre_fmt.extension()
                    };
                    let clean_name = sanitize_filename(&basename, tentative_ext);
                    let (target, final_name) = dedupe_output_path(&out_dir, &clean_name);

                    match scrub_file_with_key(&bytes, opts, secret_key, Some(final_name.clone())) {
                        Ok((sterile, result)) => {
                            // If output extension differed, re-dedupe safely
                            let final_target = if target
                                .extension()
                                .and_then(|e| e.to_str())
                                != Some(result.output_extension.as_str())
                            {
                                let alt = sanitize_filename(&basename, &result.output_extension);
                                dedupe_output_path(&out_dir, &alt).0
                            } else {
                                target
                            };
                            fs::write(&final_target, &sterile).map_err(|e| {
                                format!("failed to write {}: {e}", final_target.display())
                            })?;
                            if !result.verified_clean {
                                any_residual = true;
                            }
                            if !json {
                                println!(
                                    "[{}] {} -> {} (removed {}, surviving {})",
                                    if result.verified_clean {
                                        "CLEAN"
                                    } else {
                                        "PARTIAL"
                                    },
                                    path.display(),
                                    final_target.display(),
                                    result.removed_findings,
                                    result.total_post_scrub_findings
                                );
                            }
                            receipts.push(result.receipt);
                        }
                        Err(err) => {
                            if !json {
                                eprintln!("[SKIP] {basename} — {err}");
                            }
                            skipped_entries.push(SkippedEntry {
                                basename,
                                reason: err.to_string(),
                            });
                        }
                    }
                }

                let manifest_sha =
                    compute_batch_manifest_sha256(&receipts).map_err(|e| e.to_string())?;
                let bundle = BatchReceiptBundle {
                    schema: BATCH_RECEIPT_SCHEMA_V2.to_string(),
                    tool: "BLEACH".to_string(),
                    tool_version: env!("CARGO_PKG_VERSION").to_string(),
                    build_commit: build_commit_str(),
                    receipts,
                    skipped_entries,
                    receipts_manifest_sha256: manifest_sha,
                };

                if let Some(r_path) = receipt {
                    let body =
                        serde_json::to_string_pretty(&bundle).map_err(|e| e.to_string())?;
                    fs::write(&r_path, body).map_err(|e| {
                        format!("failed to write receipt {}: {e}", r_path.display())
                    })?;
                }
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&bundle).map_err(|e| e.to_string())?
                    );
                }
                return Ok(if any_residual {
                    ExitCode::from(2)
                } else {
                    ExitCode::SUCCESS
                });
            }

            let bytes =
                fs::read(&file).map_err(|e| format!("failed to read {}: {e}", file.display()))?;
            let fname = file
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("file");
            let pre_ext = if mask_faces {
                if out.as_ref().is_some_and(|p| {
                    !p.extension().is_some_and(|e| e.eq_ignore_ascii_case("png"))
                }) {
                    return Err("--mask-faces requires a .png output path".into());
                }
                "png"
            } else {
                bleach_core::detect_format(&bytes).extension()
            };
            let provisional_name = out
                .as_ref()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .map(|s| s.to_string())
                .unwrap_or_else(|| sanitize_filename(fname, pre_ext));

            let (sterile, result) = bleach_core::scrub_with_image_filter(
                &bytes,
                opts,
                secret_key,
                Some(provisional_name),
                mask_faces.then_some(faces::mask),
            )
            .map_err(|e| e.to_string())?;
            if mask_faces {
                eprintln!("{}", result.notes.last().expect("image filter note"));
            }
            let out_path = match out {
                Some(p) => p,
                None => {
                    let clean_name = sanitize_filename(fname, &result.output_extension);
                    file.parent()
                        .unwrap_or_else(|| Path::new("."))
                        .join(clean_name)
                }
            };
            fs::write(&out_path, &sterile)
                .map_err(|e| format!("failed to write {}: {e}", out_path.display()))?;
            if let Some(r_path) = receipt {
                let body =
                    serde_json::to_string_pretty(&result.receipt).map_err(|e| e.to_string())?;
                fs::write(&r_path, body)
                    .map_err(|e| format!("failed to write receipt {}: {e}", r_path.display()))?;
            }
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&result).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "BLEACH {} -> {}",
                    if mask_faces && result.verified_clean {
                        "EXPERIMENTAL FACE MASKS (REVIEW REQUIRED)"
                    } else if result.verified_clean {
                        "STERILE EXPORT"
                    } else {
                        "PARTIAL EXPORT (RESIDUAL FINDINGS REMAIN)"
                    },
                    out_path.display()
                );
                println!(
                    "  Detected {} | Removed {} | Post-scrub remaining: {} | Size: {} -> {} bytes (delta {:+}B)",
                    result.detected_findings,
                    result.removed_findings,
                    result.total_post_scrub_findings,
                    result.original_bytes,
                    result.sterile_bytes,
                    -result.bytes_removed
                );
                println!(
                    "  SHA-256: {} | Receipt Key: {} ({})",
                    result.sterile_sha256,
                    result.receipt.signature.key_id,
                    result.receipt.signature.key_mode
                );
            }
            Ok(if result.verified_clean {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            })
        }
        Commands::Receipt {
            verify,
            pubkey,
            json,
        } => {
            let content = fs::read_to_string(&verify)
                .map_err(|e| format!("failed to read receipt {}: {e}", verify.display()))?;
            let res = verify_receipt_json(&content, pubkey.as_deref());
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
                );
            } else if res.valid {
                println!(
                    "RECEIPT VALID ({}) | key_id={} ({}) | canonical_sha256={}",
                    res.schema, res.key_id, res.key_mode, res.canonical_sha256
                );
            } else {
                eprintln!("RECEIPT INVALID: {}", res.reason);
            }
            Ok(if res.valid {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
        Commands::Text {
            input,
            sterile_only,
            json,
        } => {
            let content = if Path::new(&input).is_file() {
                fs::read_to_string(&input).map_err(|e| format!("failed to read {input}: {e}"))?
            } else {
                input
            };
            let report = inspect_and_scrub_text(&content).map_err(|e| e.to_string())?;
            if sterile_only {
                print!("{}", report.sterile_text);
            } else if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "BLEACH TEXT X-RAY | {} total artifacts ({} critical, {} warning)",
                    report.stats.total_artifacts, report.critical_count, report.warning_count
                );
                for p in &report.decoded_payloads {
                    println!("  [DECODED:{}] => {}", p.scheme, p.decoded_text);
                }
                println!("--- STERILE OUTPUT ---\n{}", report.sterile_text);
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Demo { kind, out } => {
            let (default_name, bytes) = match kind {
                DemoKind::Text => ("bleach-demo-text.txt", generate_demo_text().into_bytes()),
                DemoKind::Image => ("bleach-demo-photo.jpg", generate_demo_image()),
                DemoKind::Pdf => ("bleach-demo-doc.pdf", generate_demo_pdf()),
                DemoKind::Docx => ("bleach-demo-memo.docx", generate_demo_docx()),
                DemoKind::Audio => ("bleach-demo-audio.wav", generate_demo_audio()),
            };
            let target = out.unwrap_or_else(|| PathBuf::from(default_name));
            fs::write(&target, &bytes)
                .map_err(|e| format!("failed to write {}: {e}", target.display()))?;
            println!(
                "Wrote booby-trapped demo sample ({} bytes) to {}",
                bytes.len(),
                target.display()
            );
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("bleach error: {msg}");
            ExitCode::FAILURE
        }
    }
}

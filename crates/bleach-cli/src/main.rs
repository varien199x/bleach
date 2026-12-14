use bleach_core::demo::{
    generate_demo_audio, generate_demo_image, generate_demo_pdf, generate_demo_text,
};
use bleach_core::text::inspect_and_scrub_text;
use bleach_core::{ScrubOptions, Severity, inspect_file, sanitize_filename, scrub_file};
use clap::{Parser, Subcommand, ValueEnum};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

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
        /// Path to PNG, JPEG, WebP, PDF, WAV, MP3, FLAC, or MP4/M4A file
        file: PathBuf,
        /// Output full forensic JSON report
        #[arg(long)]
        json: bool,
    },
    /// Rebuild a sterile copy of a file and verify 0 surviving metadata artifacts
    Scrub {
        /// Input file path
        file: PathBuf,
        /// Output path (defaults to <stem>-bleach.<ext> alongside input)
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Images: apply CSPRNG-seeded ±2 LSB perturbation to disrupt PRNU/perceptual hashes
        #[arg(long)]
        prnu: bool,
        /// Images: force JPEG output
        #[arg(long)]
        jpeg: bool,
        /// PDFs: nuclear flatten into minimal single-revision Helvetica PDF
        #[arg(long)]
        nuclear: bool,
        /// Output full verification JSON report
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
    Audio,
}

fn severity_tag(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "CRIT",
        Severity::Warning => "WARN",
        Severity::Info => "INFO",
    }
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Commands::Inspect { file, json } => {
            let bytes = fs::read(&file).map_err(|e| format!("failed to read {}: {e}", file.display()))?;
            let report = inspect_file(&bytes).map_err(|e| e.to_string())?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
                return Ok(());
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
            Ok(())
        }
        Commands::Scrub {
            file,
            out,
            prnu,
            jpeg,
            nuclear,
            json,
        } => {
            let bytes = fs::read(&file).map_err(|e| format!("failed to read {}: {e}", file.display()))?;
            let opts = ScrubOptions {
                prnu_perturbation: prnu,
                prefer_jpeg: jpeg,
                pdf_nuclear_flatten: nuclear,
            };
            let (sterile, result) = scrub_file(&bytes, opts).map_err(|e| e.to_string())?;
            let out_path = match out {
                Some(p) => p,
                None => {
                    let fname = file
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("file");
                    let clean_name = sanitize_filename(fname, &result.output_extension);
                    file.parent()
                        .unwrap_or_else(|| Path::new("."))
                        .join(clean_name)
                }
            };
            fs::write(&out_path, &sterile)
                .map_err(|e| format!("failed to write {}: {e}", out_path.display()))?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&result).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "BLEACH STERILE EXPORT -> {}",
                    out_path.display()
                );
                println!(
                    "  Removed {} artifacts | Surviving: {} | Size: {} -> {} bytes (delta {:+}B)",
                    result.removed_findings,
                    result.surviving_findings,
                    result.original_bytes,
                    result.sterile_bytes,
                    -result.bytes_removed
                );
                println!("  SHA-256: {}", result.sterile_sha256);
            }
            Ok(())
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
            Ok(())
        }
        Commands::Demo { kind, out } => {
            let (default_name, bytes) = match kind {
                DemoKind::Text => ("bleach-demo-text.txt", generate_demo_text().into_bytes()),
                DemoKind::Image => ("bleach-demo-photo.jpg", generate_demo_image()),
                DemoKind::Pdf => ("bleach-demo-doc.pdf", generate_demo_pdf()),
                DemoKind::Audio => ("bleach-demo-audio.wav", generate_demo_audio()),
            };
            let target = out.unwrap_or_else(|| PathBuf::from(default_name));
            fs::write(&target, &bytes)
                .map_err(|e| format!("failed to write {}: {e}", target.display()))?;
            println!("Wrote booby-trapped demo sample ({} bytes) to {}", bytes.len(), target.display());
            Ok(())
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("bleach error: {msg}");
            ExitCode::FAILURE
        }
    }
}

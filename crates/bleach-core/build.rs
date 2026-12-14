use std::process::Command;

fn main() {
    println!("cargo::rustc-check-cfg=cfg(fuzzing)");
    println!("cargo::rerun-if-changed=../../.git/HEAD");

    if let Ok(output) = Command::new("git").args(["rev-parse", "HEAD"]).output()
        && output.status.success()
        && let Ok(sha) = String::from_utf8(output.stdout)
    {
        let trimmed = sha.trim();
        if !trimmed.is_empty() {
            println!("cargo::rustc-env=VERGEN_GIT_SHA={trimmed}");
        }
    }
}

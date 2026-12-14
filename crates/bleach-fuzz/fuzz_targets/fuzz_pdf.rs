#![no_main]

use bleach_core::ScrubOptions;
use bleach_core::pdf_forensics::{inspect_pdf, scrub_pdf};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = inspect_pdf(data);
    if let Ok((sterile, _, _)) = scrub_pdf(data, ScrubOptions::default()) {
        if let Ok(check) = inspect_pdf(&sterile) {
            assert_eq!(
                check.findings.iter().filter(|f| f.removable).count(),
                0,
                "structural PDF scrub left surviving removable finding"
            );
        }
    }
    let _ = scrub_pdf(
        data,
        ScrubOptions {
            pdf_nuclear_flatten: true,
            ..Default::default()
        },
    );
});

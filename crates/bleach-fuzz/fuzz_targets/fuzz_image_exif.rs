#![no_main]

use bleach_core::{ScrubOptions, inspect_file, scrub_file};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = inspect_file(data);
    if let Ok((_, res)) = scrub_file(data, ScrubOptions::default()) {
        assert_eq!(
            res.surviving_findings, 0,
            "image/container scrub left surviving removable finding"
        );
    }
});

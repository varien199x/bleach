#![no_main]

use bleach_core::text::inspect_and_scrub_text;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(rep) = inspect_and_scrub_text(text) {
            let verify = inspect_and_scrub_text(&rep.sterile_text)
                .expect("sterile text must remain inspectable");
            assert_eq!(
                verify.stats.total_artifacts, 0,
                "sterile text retained surviving artifacts"
            );
        }
    }
});

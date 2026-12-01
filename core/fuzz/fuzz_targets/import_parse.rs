#![no_main]

use astra_import::parse;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(import) = parse(data, None) {
        assert!(import.candidates.len() + import.skipped.len() <= astra_import::MAX_ITEMS);
        assert!(!import.format.is_encrypted());
    }
});

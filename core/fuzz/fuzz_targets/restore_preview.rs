#![no_main]

use astra_vault::fuzzing::preview_restore;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    preview_restore(data);
});

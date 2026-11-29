#![no_main]

use astra_vault::fuzzing::decode_registry_entry;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    decode_registry_entry(data);
});

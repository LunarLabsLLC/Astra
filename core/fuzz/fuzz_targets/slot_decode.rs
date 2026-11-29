#![no_main]

use astra_vault::fuzzing::decode_slot;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    decode_slot(data);
});

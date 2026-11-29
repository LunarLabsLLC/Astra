#![no_main]

use astra_vault::fuzzing::unlock_mutated_store;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    unlock_mutated_store(data);
});

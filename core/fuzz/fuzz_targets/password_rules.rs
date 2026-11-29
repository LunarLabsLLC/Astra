#![no_main]

use astra_vault::fuzzing::password_rules;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    password_rules(data);
});

#![no_main]

use astra_vault::fuzzing::{decode_backup_contents, folder_round_trips};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    decode_backup_contents(data);
    assert!(folder_round_trips(data));
});

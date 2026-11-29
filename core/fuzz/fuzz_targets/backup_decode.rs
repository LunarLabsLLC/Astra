#![no_main]

use astra_vault::BackupFile;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(backup) = BackupFile::from_bytes(data) {
        assert_eq!(backup.to_bytes(), data);
    }
});

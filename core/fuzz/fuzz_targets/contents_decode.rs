#![no_main]

use astra_vault::{BackupContents, Folder};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = BackupContents::from_cbor(data);
    if let Ok(folder) = Folder::from_cbor(data) {
        assert_eq!(folder.to_cbor(), data);
    }
});

#![no_main]

use astra_vault::{BackupContents, Folder};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(contents) = BackupContents::from_cbor(data) {
        assert_eq!(contents.to_cbor().as_slice(), data);
    }
    if let Ok(folder) = Folder::from_cbor(data) {
        assert_eq!(folder.to_cbor(), data);
    }
});

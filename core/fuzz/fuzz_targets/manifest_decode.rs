#![no_main]

use astra_vault::SignedManifest;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(manifest) = SignedManifest::from_cbor(data) {
        assert_eq!(manifest.to_cbor(), data);
    }
});

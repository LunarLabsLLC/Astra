#![no_main]

use astra_crypto::RecoveryKey;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(key) = RecoveryKey::parse(text) else {
        return;
    };
    let encoded = key.encode();
    let reparsed = RecoveryKey::parse(&encoded).expect("canonical output parses");
    assert!(reparsed.encode() == encoded);
});

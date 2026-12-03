use astra_crypto::{NONCE_LEN, Nonce, Purpose, SymmetricKey};
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};
use zeroize::Zeroizing;

use super::VaultStore;
use crate::cbor::{decode_canonical, encode};
use crate::{AccountId, DeviceId, VaultError, WrapContext};

pub const MAX_DEVICE_NAME_LEN: usize = 64;
pub const MAX_DEVICE_PLATFORM_LEN: usize = 32;
pub const MAX_DEVICE_LABEL_LEN: usize = 512;
const LABEL_VERSION: u64 = 1;
const PADDED_LEN: usize = 2 + MAX_DEVICE_NAME_LEN + MAX_DEVICE_PLATFORM_LEN;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceLabel {
    pub name: String,
    pub platform: String,
}

impl DeviceLabel {
    pub fn new(name: &str, platform: &str) -> Result<Self, VaultError> {
        let label = Self {
            name: name.trim().to_owned(),
            platform: platform.trim().to_owned(),
        };
        label.validate()?;
        Ok(label)
    }

    fn validate(&self) -> Result<(), VaultError> {
        let valid = |text: &str, max: usize| {
            !text.is_empty()
                && text.len() <= max
                && text.trim() == text
                && !text.chars().any(|c| c.is_control() || is_bidi_control(c))
        };
        if valid(&self.name, MAX_DEVICE_NAME_LEN) && valid(&self.platform, MAX_DEVICE_PLATFORM_LEN)
        {
            Ok(())
        } else {
            Err(VaultError::InvalidField)
        }
    }

    fn to_padded(&self) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        self.validate()?;
        let mut bytes = Zeroizing::new(Vec::with_capacity(PADDED_LEN));
        for text in [&self.name, &self.platform] {
            bytes.push(u8::try_from(text.len()).map_err(|_| VaultError::InvalidField)?);
            bytes.extend_from_slice(text.as_bytes());
        }
        bytes.resize(PADDED_LEN, 0);
        Ok(bytes)
    }

    fn from_padded(bytes: &[u8]) -> Result<Self, VaultError> {
        if bytes.len() != PADDED_LEN {
            return Err(VaultError::Malformed);
        }
        let mut rest = bytes;
        let mut text = || {
            let (&len, tail) = rest.split_first().ok_or(VaultError::Malformed)?;
            let (value, tail) = tail
                .split_at_checked(usize::from(len))
                .ok_or(VaultError::Malformed)?;
            rest = tail;
            String::from_utf8(value.to_vec()).map_err(|_| VaultError::Malformed)
        };
        let label = Self {
            name: text()?,
            platform: text()?,
        };
        if rest.iter().any(|byte| *byte != 0) {
            return Err(VaultError::Malformed);
        }
        label.validate()?;
        Ok(label)
    }
}

fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireLabel {
    v: u64,
    ct: ByteBuf,
    epoch: u64,
    nonce: ByteArray<NONCE_LEN>,
}

pub(crate) fn seal_label(
    user_key: &SymmetricKey,
    account: AccountId,
    epoch: u64,
    device: DeviceId,
    label: &DeviceLabel,
    nonce: Nonce,
) -> Result<Vec<u8>, VaultError> {
    let ct = astra_crypto::encrypt(
        &user_key.derive(Purpose::DeviceLabel),
        &nonce,
        &WrapContext::DeviceLabel {
            account,
            epoch,
            device,
        }
        .aad(),
        &label.to_padded()?,
    )?;
    Ok(encode(&WireLabel {
        v: LABEL_VERSION,
        ct: ByteBuf::from(ct),
        epoch,
        nonce: ByteArray::new(*nonce.as_bytes()),
    }))
}

pub(crate) fn open_label(
    user_key: &SymmetricKey,
    account: AccountId,
    device: DeviceId,
    blob: &[u8],
) -> Result<DeviceLabel, VaultError> {
    let wire = wire_label(blob)?;
    let plaintext = astra_crypto::decrypt(
        &user_key.derive(Purpose::DeviceLabel),
        &Nonce::from_bytes(wire.nonce.into_array()),
        &WrapContext::DeviceLabel {
            account,
            epoch: wire.epoch,
            device,
        }
        .aad(),
        &wire.ct,
    )?;
    DeviceLabel::from_padded(plaintext.as_bytes())
}

fn wire_label(blob: &[u8]) -> Result<WireLabel, VaultError> {
    let wire: WireLabel = decode_canonical(blob, MAX_DEVICE_LABEL_LEN)?;
    if wire.v != LABEL_VERSION {
        return Err(VaultError::UnsupportedVersion);
    }
    Ok(wire)
}

pub fn device_label_epoch(blob: &[u8]) -> Result<u64, VaultError> {
    Ok(wire_label(blob)?.epoch)
}

impl VaultStore {
    pub fn seal_device_label(
        &self,
        device: DeviceId,
        label: &DeviceLabel,
    ) -> Result<(u64, Vec<u8>), VaultError> {
        if self.registry.active(device).is_none() {
            return Err(VaultError::NotFound);
        }
        let epoch = self.registry.epoch();
        let blob = seal_label(
            &self.user_key,
            self.registry.account(),
            epoch,
            device,
            label,
            Nonce::generate()?,
        )?;
        Ok((epoch, blob))
    }

    pub fn open_device_label(
        &self,
        device: DeviceId,
        blob: &[u8],
    ) -> Result<DeviceLabel, VaultError> {
        if device_label_epoch(blob)? != self.registry.epoch() {
            return Err(VaultError::Stale);
        }
        open_label(&self.user_key, self.registry.account(), device, blob)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ID_LEN;
    use serde_json::{Value, json};

    fn label() -> DeviceLabel {
        DeviceLabel::new("Test Phone", "iOS").unwrap()
    }

    fn render() -> Value {
        let user_key = SymmetricKey::from_bytes([0x41; 32]);
        let account = AccountId([0x42; ID_LEN]);
        let device = DeviceId([0x43; ID_LEN]);
        let nonce = Nonce::from_bytes([0x44; NONCE_LEN]);
        let blob = seal_label(&user_key, account, 7, device, &label(), nonce).unwrap();
        json!({
            "description": "Device label: deterministic CBOR {v: 1, ct, epoch, nonce}; ct is XChaCha20-Poly1305 under HKDF-SHA-256(User Key of epoch, \"astra/v1/device-label\") of a 98-byte plaintext [len(name)][name][len(platform)][platform] zero-padded; aad is the key-wrap aad map with kind \"device-label\", label \"astra/v1/device-label\", account, epoch and device",
            "user_key_hex": hex::encode([0x41u8; 32]),
            "account_hex": hex::encode(account.0),
            "device_hex": hex::encode(device.0),
            "epoch": 7,
            "nonce_hex": hex::encode([0x44u8; NONCE_LEN]),
            "name": "Test Phone",
            "platform": "iOS",
            "aad_hex": hex::encode(WrapContext::DeviceLabel { account, epoch: 7, device }.aad()),
            "label_hex": hex::encode(blob),
        })
    }

    #[test]
    #[ignore]
    fn print_vectors() {
        println!("{}", serde_json::to_string_pretty(&render()).unwrap());
    }

    #[test]
    fn labels_match_the_shared_vectors() {
        let vectors: Value = serde_json::from_str(include_str!(
            "../../../../../spec/vectors/vault/device-label.json"
        ))
        .unwrap();
        assert_eq!(vectors, render());
        let user_key = SymmetricKey::from_bytes([0x41; 32]);
        let account = AccountId([0x42; ID_LEN]);
        let blob = hex::decode(vectors["label_hex"].as_str().unwrap()).unwrap();
        assert_eq!(
            open_label(&user_key, account, DeviceId([0x43; ID_LEN]), &blob).unwrap(),
            label()
        );
        assert_eq!(device_label_epoch(&blob).unwrap(), 7);
    }

    #[test]
    fn a_label_opens_only_for_its_device_account_and_key() {
        let user_key = SymmetricKey::from_bytes([0x41; 32]);
        let account = AccountId([0x42; ID_LEN]);
        let device = DeviceId([0x43; ID_LEN]);
        let nonce = Nonce::from_bytes([0x44; NONCE_LEN]);
        let blob = seal_label(&user_key, account, 7, device, &label(), nonce).unwrap();
        for (key, account, device) in [
            ([0x41; 32], account, DeviceId([0x45; ID_LEN])),
            ([0x41; 32], AccountId([0x45; ID_LEN]), device),
            ([0x45; 32], account, device),
        ] {
            let key = SymmetricKey::from_bytes(key);
            assert!(open_label(&key, account, device, &blob).is_err());
        }
        let mut wire: WireLabel = decode_canonical(&blob, MAX_DEVICE_LABEL_LEN).unwrap();
        wire.epoch = 8;
        assert!(open_label(&user_key, account, device, &encode(&wire)).is_err());
    }

    #[test]
    fn labels_refuse_empty_long_or_control_text() {
        assert!(DeviceLabel::new("  ", "iOS").is_err());
        assert!(DeviceLabel::new("a\nb", "iOS").is_err());
        assert!(DeviceLabel::new("Laptop\u{202E}enohP", "iOS").is_err());
        assert!(DeviceLabel::new("Laptop", "\u{2066}iOS").is_err());
        assert!(DeviceLabel::new(&"x".repeat(MAX_DEVICE_NAME_LEN + 1), "iOS").is_err());
        assert!(DeviceLabel::new("Laptop", &"x".repeat(MAX_DEVICE_PLATFORM_LEN + 1)).is_err());
        let longest = DeviceLabel::new(
            &"x".repeat(MAX_DEVICE_NAME_LEN),
            &"y".repeat(MAX_DEVICE_PLATFORM_LEN),
        )
        .unwrap();
        assert_eq!(
            DeviceLabel::from_padded(&longest.to_padded().unwrap()).unwrap(),
            longest
        );
        assert_eq!(
            DeviceLabel::new(" Laptop ", "Linux").unwrap().name,
            "Laptop"
        );
    }
}

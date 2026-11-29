use crate::{
    CryptoError, KEY_LEN, Nonce, Purpose, SubKey, SymmetricKey, TAG_LEN, decrypt, encrypt,
};

pub const WRAPPED_KEY_LEN: usize = KEY_LEN + TAG_LEN;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceKeyKind {
    Wrapping,
    Agreement,
}

impl DeviceKeyKind {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Wrapping => "wrapping",
            Self::Agreement => "agreement",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        [Self::Wrapping, Self::Agreement]
            .into_iter()
            .find(|kind| kind.name() == name)
    }
}

pub trait DeviceWrappingKey {
    fn kind(&self) -> DeviceKeyKind;

    fn wrap(&self, aad: &[u8], key: &[u8]) -> Result<Vec<u8>, CryptoError>;

    fn unwrap(
        &self,
        aad: &[u8],
        wrapped: &[u8],
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, CryptoError>;
}

pub fn wrap_key(
    wrapping: &SubKey,
    nonce: &Nonce,
    aad: &[u8],
    key: &SymmetricKey,
) -> Result<[u8; WRAPPED_KEY_LEN], CryptoError> {
    require_key_wrap(wrapping)?;
    encrypt(wrapping, nonce, aad, key.expose())?
        .try_into()
        .map_err(|_| CryptoError::Encrypt)
}

pub fn unwrap_key(
    wrapping: &SubKey,
    nonce: &Nonce,
    aad: &[u8],
    wrapped: &[u8; WRAPPED_KEY_LEN],
) -> Result<SymmetricKey, CryptoError> {
    require_key_wrap(wrapping)?;
    SymmetricKey::from_slice(decrypt(wrapping, nonce, aad, wrapped)?.as_bytes())
}

pub fn wrap_with_device(
    device: &dyn DeviceWrappingKey,
    aad: &[u8],
    key: &SymmetricKey,
) -> Result<Vec<u8>, CryptoError> {
    device.wrap(aad, key.expose())
}

pub fn unwrap_with_device(
    device: &dyn DeviceWrappingKey,
    aad: &[u8],
    wrapped: &[u8],
) -> Result<SymmetricKey, CryptoError> {
    SymmetricKey::from_slice(&device.unwrap(aad, wrapped)?)
}

pub fn wrap_pair_with_device(
    device: &dyn DeviceWrappingKey,
    aad: &[u8],
    first: &SymmetricKey,
    second: &SymmetricKey,
) -> Result<Vec<u8>, CryptoError> {
    let mut pair = zeroize::Zeroizing::new([0u8; 2 * KEY_LEN]);
    pair[..KEY_LEN].copy_from_slice(first.expose());
    pair[KEY_LEN..].copy_from_slice(second.expose());
    device.wrap(aad, pair.as_slice())
}

pub fn unwrap_pair_with_device(
    device: &dyn DeviceWrappingKey,
    aad: &[u8],
    wrapped: &[u8],
) -> Result<(SymmetricKey, SymmetricKey), CryptoError> {
    let pair = device.unwrap(aad, wrapped)?;
    if pair.len() != 2 * KEY_LEN {
        return Err(CryptoError::DeviceKey);
    }
    let (first, second) = pair.split_at(KEY_LEN);
    Ok((
        SymmetricKey::from_slice(first)?,
        SymmetricKey::from_slice(second)?,
    ))
}

fn require_key_wrap(key: &SubKey) -> Result<(), CryptoError> {
    if key.purpose() == Purpose::KeyWrap {
        Ok(())
    } else {
        Err(CryptoError::WrongPurpose)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(serde::Deserialize)]
    struct Vector {
        wrapping_key_hex: String,
        key_wrap_subkey_hex: String,
        nonce_hex: String,
        aad_hex: String,
        key_hex: String,
        wrapped_hex: String,
    }

    fn array<const N: usize>(text: &str) -> [u8; N] {
        hex::decode(text).unwrap().try_into().unwrap()
    }

    #[test]
    fn wrapping_matches_the_shared_vector() {
        let vector: Vector = serde_json::from_str(include_str!(
            "../../../../spec/vectors/crypto/key-wrap.json"
        ))
        .unwrap();
        let wrapping =
            SymmetricKey::from_bytes(array(&vector.wrapping_key_hex)).derive(Purpose::KeyWrap);
        assert_eq!(
            hex::encode(wrapping.to_key().expose()),
            vector.key_wrap_subkey_hex
        );
        let nonce = Nonce::from_bytes(array(&vector.nonce_hex));
        let aad = hex::decode(&vector.aad_hex).unwrap();
        let key = SymmetricKey::from_bytes(array(&vector.key_hex));
        let wrapped = wrap_key(&wrapping, &nonce, &aad, &key).unwrap();
        assert_eq!(hex::encode(wrapped), vector.wrapped_hex);
        let unwrapped = unwrap_key(&wrapping, &nonce, &aad, &wrapped).unwrap();
        assert_eq!(unwrapped.expose(), key.expose());
        let mut tampered = wrapped;
        tampered[0] ^= 1;
        assert_eq!(
            unwrap_key(&wrapping, &nonce, &aad, &tampered).err(),
            Some(CryptoError::Decrypt)
        );
        assert_eq!(
            unwrap_key(&wrapping, &nonce, b"other", &wrapped).err(),
            Some(CryptoError::Decrypt)
        );
    }

    #[test]
    fn only_key_wrap_subkeys_wrap_keys() {
        let root = SymmetricKey::generate().unwrap();
        let nonce = Nonce::generate().unwrap();
        let key = SymmetricKey::generate().unwrap();
        for purpose in Purpose::ALL.into_iter().filter(|p| *p != Purpose::KeyWrap) {
            assert_eq!(
                wrap_key(&root.derive(purpose), &nonce, b"aad", &key).err(),
                Some(CryptoError::WrongPurpose),
                "{purpose:?}"
            );
            assert_eq!(
                unwrap_key(&root.derive(purpose), &nonce, b"aad", &[0; WRAPPED_KEY_LEN]).err(),
                Some(CryptoError::WrongPurpose),
                "{purpose:?}"
            );
        }
    }

    struct EchoDevice;

    impl DeviceWrappingKey for EchoDevice {
        fn kind(&self) -> DeviceKeyKind {
            DeviceKeyKind::Wrapping
        }

        fn wrap(&self, aad: &[u8], key: &[u8]) -> Result<Vec<u8>, CryptoError> {
            Ok([aad, key].concat())
        }

        fn unwrap(
            &self,
            aad: &[u8],
            wrapped: &[u8],
        ) -> Result<zeroize::Zeroizing<Vec<u8>>, CryptoError> {
            wrapped
                .strip_prefix(aad)
                .map(|key| zeroize::Zeroizing::new(key.to_vec()))
                .ok_or(CryptoError::DeviceKey)
        }
    }

    #[test]
    fn device_unwrap_requires_a_full_length_key() {
        let key = SymmetricKey::from_bytes([4; KEY_LEN]);
        let wrapped = wrap_with_device(&EchoDevice, b"aad", &key).unwrap();
        assert_eq!(
            unwrap_with_device(&EchoDevice, b"aad", &wrapped)
                .unwrap()
                .expose(),
            key.expose()
        );
        assert!(unwrap_with_device(&EchoDevice, b"aad", &wrapped[..wrapped.len() - 1]).is_err());
        assert_eq!(
            unwrap_with_device(&EchoDevice, b"other", &wrapped).err(),
            Some(CryptoError::DeviceKey)
        );
    }
}

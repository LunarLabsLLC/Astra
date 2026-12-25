use hpke::aead::{AeadTag, ChaCha20Poly1305};
use hpke::inout::InOutBuf;
use hpke::kdf::HkdfSha256;
use hpke::kem::{X25519HkdfSha256, XWingRejectNonContrib};
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use zeroize::Zeroizing;

use crate::{
    CryptoError, KEY_LEN, Plaintext, SubKey, Suite, SymmetricKey, TAG_LEN, WRAPPED_KEY_LEN, sha256,
};

pub const SEALING_PUBLIC_KEY_LEN: usize = 32;
pub const ENCAPPED_KEY_LEN: usize = 32;
pub const XWING_PUBLIC_KEY_LEN: usize = 1216;
pub const XWING_ENCAPPED_KEY_LEN: usize = 1120;

const X25519_PROBE_SCALAR: [u8; 32] = [1; 32];

type X25519Kem = X25519HkdfSha256;
type XWingKem = XWingRejectNonContrib;

pub enum SealingKey {
    X25519(<X25519Kem as Kem>::PrivateKey),
    XWing(Box<<XWingKem as Kem>::PrivateKey>),
}

impl SealingKey {
    pub fn from_seed(seed: &SymmetricKey) -> Result<Self, CryptoError> {
        Self::from_seed_for_suite(Suite::One, seed)
    }

    pub fn from_seed_for_suite(suite: Suite, seed: &SymmetricKey) -> Result<Self, CryptoError> {
        match suite {
            Suite::One => <X25519Kem as Kem>::PrivateKey::from_bytes(seed.expose())
                .map(Self::X25519)
                .map_err(|_| CryptoError::InvalidPublicKey),
            Suite::Two => <XWingKem as Kem>::PrivateKey::from_bytes(seed.expose())
                .map(|key| Self::XWing(Box::new(key)))
                .map_err(|_| CryptoError::InvalidPublicKey),
        }
    }

    pub(crate) fn from_subkey(subkey: &SubKey) -> Result<Self, CryptoError> {
        Self::from_seed(&subkey.to_key())
    }

    pub const fn suite(&self) -> Suite {
        match self {
            Self::X25519(_) => Suite::One,
            Self::XWing(_) => Suite::Two,
        }
    }

    pub fn public_key(&self) -> SealingPublicKey {
        match self {
            Self::X25519(private) => {
                let mut bytes = [0u8; SEALING_PUBLIC_KEY_LEN];
                X25519Kem::sk_to_pk(private).write_exact(&mut bytes);
                SealingPublicKey::X25519(bytes)
            }
            Self::XWing(private) => {
                let mut bytes = Box::new([0u8; XWING_PUBLIC_KEY_LEN]);
                XWingKem::sk_to_pk(private).write_exact(bytes.as_mut_slice());
                SealingPublicKey::XWing(bytes)
            }
        }
    }

    pub fn open_key(
        &self,
        info: &[u8],
        aad: &[u8],
        sealed: &SealedKey,
    ) -> Result<SymmetricKey, CryptoError> {
        if self.suite() != sealed.suite {
            return Err(CryptoError::Decrypt);
        }
        let tag = AeadTag::<ChaCha20Poly1305>::from_bytes(&sealed.ciphertext[KEY_LEN..])
            .map_err(|_| CryptoError::Decrypt)?;
        let mut buffer = Zeroizing::new([0u8; KEY_LEN]);
        buffer.copy_from_slice(&sealed.ciphertext[..KEY_LEN]);
        match self {
            Self::X25519(private) => {
                let encapped = <X25519Kem as Kem>::EncappedKey::from_bytes(&sealed.encapped)
                    .map_err(|_| CryptoError::Decrypt)?;
                hpke::single_shot_open_inout_detached::<ChaCha20Poly1305, HkdfSha256, X25519Kem>(
                    &OpModeR::Base,
                    private,
                    &encapped,
                    info,
                    InOutBuf::from(buffer.as_mut_slice()),
                    aad,
                    &tag,
                )
                .map_err(|_| CryptoError::Decrypt)?;
            }
            Self::XWing(private) => {
                let encapped = <XWingKem as Kem>::EncappedKey::from_bytes(&sealed.encapped)
                    .map_err(|_| CryptoError::Decrypt)?;
                hpke::single_shot_open_inout_detached::<ChaCha20Poly1305, HkdfSha256, XWingKem>(
                    &OpModeR::Base,
                    private,
                    &encapped,
                    info,
                    InOutBuf::from(buffer.as_mut_slice()),
                    aad,
                    &tag,
                )
                .map_err(|_| CryptoError::Decrypt)?;
            }
        }
        SymmetricKey::from_slice(buffer.as_slice())
    }

    pub fn open_bytes(
        &self,
        info: &[u8],
        aad: &[u8],
        sealed: &SealedBytes,
    ) -> Result<Plaintext, CryptoError> {
        if self.suite() != sealed.suite || sealed.ciphertext.len() < TAG_LEN {
            return Err(CryptoError::Decrypt);
        }
        let split = sealed.ciphertext.len() - TAG_LEN;
        let tag = AeadTag::<ChaCha20Poly1305>::from_bytes(&sealed.ciphertext[split..])
            .map_err(|_| CryptoError::Decrypt)?;
        let mut buffer = Zeroizing::new(sealed.ciphertext[..split].to_vec());
        match self {
            Self::X25519(private) => {
                let encapped = <X25519Kem as Kem>::EncappedKey::from_bytes(&sealed.encapped)
                    .map_err(|_| CryptoError::Decrypt)?;
                hpke::single_shot_open_inout_detached::<ChaCha20Poly1305, HkdfSha256, X25519Kem>(
                    &OpModeR::Base,
                    private,
                    &encapped,
                    info,
                    InOutBuf::from(buffer.as_mut_slice()),
                    aad,
                    &tag,
                )
                .map_err(|_| CryptoError::Decrypt)?;
            }
            Self::XWing(private) => {
                let encapped = <XWingKem as Kem>::EncappedKey::from_bytes(&sealed.encapped)
                    .map_err(|_| CryptoError::Decrypt)?;
                hpke::single_shot_open_inout_detached::<ChaCha20Poly1305, HkdfSha256, XWingKem>(
                    &OpModeR::Base,
                    private,
                    &encapped,
                    info,
                    InOutBuf::from(buffer.as_mut_slice()),
                    aad,
                    &tag,
                )
                .map_err(|_| CryptoError::Decrypt)?;
            }
        }
        let bytes = std::mem::take(&mut *buffer);
        Ok(Plaintext::from_bytes(bytes))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SealingPublicKey {
    X25519([u8; SEALING_PUBLIC_KEY_LEN]),
    XWing(Box<[u8; XWING_PUBLIC_KEY_LEN]>),
}

impl SealingPublicKey {
    pub fn from_bytes(bytes: [u8; SEALING_PUBLIC_KEY_LEN]) -> Result<Self, CryptoError> {
        <X25519Kem as Kem>::PublicKey::from_bytes(&bytes)
            .map(|_| Self::X25519(bytes))
            .map_err(|_| CryptoError::InvalidPublicKey)
    }

    pub fn from_suite_bytes(suite: Suite, bytes: &[u8]) -> Result<Self, CryptoError> {
        match suite {
            Suite::One => {
                let array: [u8; SEALING_PUBLIC_KEY_LEN] = bytes
                    .try_into()
                    .map_err(|_| CryptoError::InvalidPublicKey)?;
                Self::from_bytes(array)
            }
            Suite::Two => {
                let array: [u8; XWING_PUBLIC_KEY_LEN] = bytes
                    .try_into()
                    .map_err(|_| CryptoError::InvalidPublicKey)?;
                xwing_recipient_key(&array)?;
                Ok(Self::XWing(Box::new(array)))
            }
        }
    }

    pub fn from_bytes_auto(bytes: &[u8]) -> Result<Self, CryptoError> {
        match bytes.len() {
            SEALING_PUBLIC_KEY_LEN => Self::from_suite_bytes(Suite::One, bytes),
            XWING_PUBLIC_KEY_LEN => Self::from_suite_bytes(Suite::Two, bytes),
            _ => Err(CryptoError::InvalidPublicKey),
        }
    }

    pub const fn suite(&self) -> Suite {
        match self {
            Self::X25519(_) => Suite::One,
            Self::XWing(_) => Suite::Two,
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::X25519(bytes) => bytes.as_slice(),
            Self::XWing(bytes) => bytes.as_slice(),
        }
    }

    pub fn fingerprint(&self) -> [u8; KEY_LEN] {
        match self {
            Self::X25519(bytes) => *bytes,
            Self::XWing(bytes) => sha256(bytes.as_slice()),
        }
    }

    pub fn belongs_to(&self, seed: &SymmetricKey) -> bool {
        SealingKey::from_seed_for_suite(self.suite(), seed)
            .is_ok_and(|key| key.public_key() == *self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedKey {
    pub suite: Suite,
    pub encapped: Vec<u8>,
    pub ciphertext: [u8; WRAPPED_KEY_LEN],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedBytes {
    pub suite: Suite,
    pub encapped: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

fn xwing_recipient_key(
    bytes: &[u8; XWING_PUBLIC_KEY_LEN],
) -> Result<<XWingKem as Kem>::PublicKey, CryptoError> {
    let public = <XWingKem as Kem>::PublicKey::from_bytes(bytes)
        .map_err(|_| CryptoError::InvalidPublicKey)?;
    let (_, x25519) = bytes
        .split_last_chunk::<SEALING_PUBLIC_KEY_LEN>()
        .ok_or(CryptoError::InvalidPublicKey)?;
    let contributory = x25519_dalek::StaticSecret::from(X25519_PROBE_SCALAR)
        .diffie_hellman(&x25519_dalek::PublicKey::from(*x25519))
        .was_contributory();
    if contributory {
        Ok(public)
    } else {
        Err(CryptoError::InvalidPublicKey)
    }
}

pub fn seal_key(
    recipient: &SealingPublicKey,
    info: &[u8],
    aad: &[u8],
    key: &SymmetricKey,
) -> Result<SealedKey, CryptoError> {
    let mut buffer = Zeroizing::new([0u8; KEY_LEN]);
    buffer.copy_from_slice(key.expose());
    let (suite, encapped_bytes, tag_bytes) = match recipient {
        SealingPublicKey::X25519(bytes) => {
            let public = <X25519Kem as Kem>::PublicKey::from_bytes(bytes)
                .map_err(|_| CryptoError::InvalidPublicKey)?;
            let (encapped, tag) =
                hpke::single_shot_seal_inout_detached::<ChaCha20Poly1305, HkdfSha256, X25519Kem>(
                    &OpModeS::Base,
                    &public,
                    info,
                    InOutBuf::from(buffer.as_mut_slice()),
                    aad,
                )
                .map_err(|_| CryptoError::Encrypt)?;
            let mut enc = vec![0u8; ENCAPPED_KEY_LEN];
            encapped.write_exact(&mut enc);
            let mut tag_bytes = [0u8; TAG_LEN];
            tag.write_exact(&mut tag_bytes);
            (Suite::One, enc, tag_bytes)
        }
        SealingPublicKey::XWing(bytes) => {
            let public = xwing_recipient_key(bytes)?;
            let (encapped, tag) =
                hpke::single_shot_seal_inout_detached::<ChaCha20Poly1305, HkdfSha256, XWingKem>(
                    &OpModeS::Base,
                    &public,
                    info,
                    InOutBuf::from(buffer.as_mut_slice()),
                    aad,
                )
                .map_err(|_| CryptoError::Encrypt)?;
            let mut enc = vec![0u8; XWING_ENCAPPED_KEY_LEN];
            encapped.write_exact(&mut enc);
            let mut tag_bytes = [0u8; TAG_LEN];
            tag.write_exact(&mut tag_bytes);
            (Suite::Two, enc, tag_bytes)
        }
    };
    let mut ciphertext = [0u8; WRAPPED_KEY_LEN];
    ciphertext[..KEY_LEN].copy_from_slice(buffer.as_slice());
    ciphertext[KEY_LEN..].copy_from_slice(&tag_bytes);
    Ok(SealedKey {
        suite,
        encapped: encapped_bytes,
        ciphertext,
    })
}

pub fn seal_bytes(
    recipient: &SealingPublicKey,
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<SealedBytes, CryptoError> {
    let mut buffer = Zeroizing::new(plaintext.to_vec());
    let (suite, encapped_bytes, tag_bytes) = match recipient {
        SealingPublicKey::X25519(bytes) => {
            let public = <X25519Kem as Kem>::PublicKey::from_bytes(bytes)
                .map_err(|_| CryptoError::InvalidPublicKey)?;
            let (encapped, tag) =
                hpke::single_shot_seal_inout_detached::<ChaCha20Poly1305, HkdfSha256, X25519Kem>(
                    &OpModeS::Base,
                    &public,
                    info,
                    InOutBuf::from(buffer.as_mut_slice()),
                    aad,
                )
                .map_err(|_| CryptoError::Encrypt)?;
            let mut enc = vec![0u8; ENCAPPED_KEY_LEN];
            encapped.write_exact(&mut enc);
            let mut tag_bytes = [0u8; TAG_LEN];
            tag.write_exact(&mut tag_bytes);
            (Suite::One, enc, tag_bytes)
        }
        SealingPublicKey::XWing(bytes) => {
            let public = xwing_recipient_key(bytes)?;
            let (encapped, tag) =
                hpke::single_shot_seal_inout_detached::<ChaCha20Poly1305, HkdfSha256, XWingKem>(
                    &OpModeS::Base,
                    &public,
                    info,
                    InOutBuf::from(buffer.as_mut_slice()),
                    aad,
                )
                .map_err(|_| CryptoError::Encrypt)?;
            let mut enc = vec![0u8; XWING_ENCAPPED_KEY_LEN];
            encapped.write_exact(&mut enc);
            let mut tag_bytes = [0u8; TAG_LEN];
            tag.write_exact(&mut tag_bytes);
            (Suite::Two, enc, tag_bytes)
        }
    };
    let mut ciphertext = Vec::with_capacity(plaintext.len() + TAG_LEN);
    ciphertext.extend_from_slice(buffer.as_slice());
    ciphertext.extend_from_slice(&tag_bytes);
    Ok(SealedBytes {
        suite,
        encapped: encapped_bytes,
        ciphertext,
    })
}

const _: () = assert!(WRAPPED_KEY_LEN == KEY_LEN + TAG_LEN);
const _: () = assert!(<XWingKem as Kem>::KEM_ID == 0x647a);
const _: () = assert!(<HkdfSha256 as hpke::kdf::Kdf>::KDF_ID == 0x0001);
const _: () = assert!(<ChaCha20Poly1305 as hpke::aead::Aead>::AEAD_ID == 0x0003);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Purpose;

    fn sealing_key(byte: u8) -> SealingKey {
        SealingKey::from_subkey(
            &SymmetricKey::from_bytes([byte; KEY_LEN]).derive(Purpose::RecoverySeal),
        )
        .unwrap()
    }

    fn xwing_key(byte: u8) -> SealingKey {
        SealingKey::from_seed_for_suite(Suite::Two, &SymmetricKey::from_bytes([byte; KEY_LEN]))
            .unwrap()
    }

    #[test]
    fn sealed_keys_open_only_with_the_matching_key_info_and_aad() {
        for (recipient, other) in [
            (sealing_key(1), sealing_key(2)),
            (xwing_key(1), xwing_key(2)),
        ] {
            let key = SymmetricKey::from_bytes([9; KEY_LEN]);
            let sealed = seal_key(&recipient.public_key(), b"info", b"aad", &key).unwrap();
            assert_eq!(sealed.suite, recipient.suite());
            assert_eq!(
                recipient
                    .open_key(b"info", b"aad", &sealed)
                    .unwrap()
                    .expose(),
                key.expose()
            );
            assert_ne!(&sealed.ciphertext[..KEY_LEN], key.expose());
            assert!(recipient.open_key(b"other", b"aad", &sealed).is_err());
            assert!(recipient.open_key(b"info", b"other", &sealed).is_err());
            assert!(other.open_key(b"info", b"aad", &sealed).is_err());
            let mut tampered = sealed.clone();
            tampered.ciphertext[0] ^= 1;
            assert!(recipient.open_key(b"info", b"aad", &tampered).is_err());
            let mut bad_enc = sealed.clone();
            let last = bad_enc.encapped.len() - 1;
            bad_enc.encapped[last] ^= 1;
            assert!(recipient.open_key(b"info", b"aad", &bad_enc).is_err());
            let again = seal_key(&recipient.public_key(), b"info", b"aad", &key).unwrap();
            assert_ne!(again.encapped, sealed.encapped);
        }
    }

    #[test]
    fn sealed_bytes_open_only_with_the_matching_key_info_and_aad() {
        for (recipient, other) in [
            (sealing_key(4), sealing_key(5)),
            (xwing_key(4), xwing_key(5)),
        ] {
            let payload = b"pairing payload bytes";
            let sealed = seal_bytes(&recipient.public_key(), b"info", b"aad", payload).unwrap();
            assert_eq!(sealed.suite, recipient.suite());
            assert_eq!(sealed.ciphertext.len(), payload.len() + TAG_LEN);
            assert_eq!(
                recipient
                    .open_bytes(b"info", b"aad", &sealed)
                    .unwrap()
                    .as_bytes(),
                payload
            );
            assert!(recipient.open_bytes(b"other", b"aad", &sealed).is_err());
            assert!(recipient.open_bytes(b"info", b"other", &sealed).is_err());
            assert!(other.open_bytes(b"info", b"aad", &sealed).is_err());
            let mut tampered = sealed.clone();
            tampered.ciphertext[0] ^= 1;
            assert!(recipient.open_bytes(b"info", b"aad", &tampered).is_err());
            let short = SealedBytes {
                suite: sealed.suite,
                encapped: sealed.encapped,
                ciphertext: vec![0; TAG_LEN - 1],
            };
            assert_eq!(
                recipient.open_bytes(b"info", b"aad", &short).err(),
                Some(CryptoError::Decrypt)
            );
        }
    }

    #[test]
    fn xwing_rejects_low_order_x25519_halves_at_decap_and_public_validation() {
        let recipient = xwing_key(6);
        let key = SymmetricKey::from_bytes([7; KEY_LEN]);
        let sealed = seal_key(&recipient.public_key(), b"info", b"aad", &key).unwrap();
        let SealingKey::XWing(private) = &recipient else {
            panic!("expected xwing key");
        };
        for point in curve25519_dalek::constants::X25519_LOW_ORDER_POINTS {
            let mut encapped = sealed.encapped.clone();
            encapped[XWING_ENCAPPED_KEY_LEN - 32..].copy_from_slice(&point.to_bytes());
            let encapped = <XWingKem as Kem>::EncappedKey::from_bytes(&encapped).unwrap();
            assert!(XWingKem::decap(private, None, &encapped).is_err());

            let mut pub_bytes = recipient.public_key().as_bytes().to_vec();
            pub_bytes[XWING_PUBLIC_KEY_LEN - 32..].copy_from_slice(&point.to_bytes());
            assert_eq!(
                SealingPublicKey::from_suite_bytes(Suite::Two, &pub_bytes).err(),
                Some(CryptoError::InvalidPublicKey)
            );
        }
    }

    #[test]
    fn public_keys_round_trip_through_bytes() {
        for key in [sealing_key(3), xwing_key(3)] {
            let public = key.public_key();
            assert_eq!(
                SealingPublicKey::from_suite_bytes(public.suite(), public.as_bytes()).unwrap(),
                public
            );
            assert_eq!(
                SealingPublicKey::from_bytes_auto(public.as_bytes()).unwrap(),
                public
            );
        }
    }
}

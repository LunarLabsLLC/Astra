use astra_crypto::{
    KEY_LEN, RecoveryKey, SealedKey, SealingPublicKey, Suite, SymmetricKey, WRAPPED_KEY_LEN,
    seal_key,
};
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};

use crate::cbor::{decode_canonical, encode};
use crate::registry::Hash;
use crate::{AccountId, FORMAT_VERSION, ID_LEN, VaultError, WrapContext, WrappedKey};

pub(crate) const RECOVERY_BLOB_INFO: &[u8] = b"astra/v1/recovery-blob";
const MAX_BLOB_LEN: usize = 2048;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RecoveryBlob {
    pub(crate) account: AccountId,
    pub(crate) epoch: u64,
    sealed: SealedKey,
}

impl RecoveryBlob {
    pub(crate) fn seal(
        public: &SealingPublicKey,
        account: AccountId,
        recovery_id: &Hash,
        epoch: u64,
        user_key: &SymmetricKey,
    ) -> Result<Vec<u8>, VaultError> {
        let sealed = seal_key(
            public,
            RECOVERY_BLOB_INFO,
            &aad(account, recovery_id, epoch),
            user_key,
        )?;
        Ok(Self {
            account,
            epoch,
            sealed,
        }
        .to_cbor())
    }

    pub(crate) fn open(&self, recovery_key: &RecoveryKey) -> Result<SymmetricKey, VaultError> {
        Ok(recovery_key
            .sealing_key_for_suite(self.sealed.suite)?
            .open_key(
                RECOVERY_BLOB_INFO,
                &aad(
                    self.account,
                    recovery_key.recovery_id().as_bytes(),
                    self.epoch,
                ),
                &self.sealed,
            )?)
    }

    pub(crate) fn to_cbor(&self) -> Vec<u8> {
        encode(&WireBlob {
            v: FORMAT_VERSION,
            ct: ByteArray::new(self.sealed.ciphertext),
            enc: ByteBuf::from(self.sealed.encapped.clone()),
            epoch: self.epoch,
            suite: self.sealed.suite.id(),
            account: ByteArray::new(self.account.0),
        })
    }

    pub(crate) fn from_cbor(bytes: &[u8]) -> Result<Self, VaultError> {
        let wire: WireBlob = decode_canonical(bytes, MAX_BLOB_LEN)?;
        if wire.v != FORMAT_VERSION {
            return Err(VaultError::UnsupportedVersion);
        }
        let suite =
            Suite::from_sealed(wire.suite, &wire.enc).ok_or(VaultError::UnsupportedSuite)?;
        let encapped = wire.enc.into_vec();
        Ok(Self {
            account: AccountId(wire.account.into_array()),
            epoch: wire.epoch,
            sealed: SealedKey {
                suite,
                encapped,
                ciphertext: wire.ct.into_array(),
            },
        })
    }
}

pub(crate) enum RecoverySlot {
    Sealed(RecoveryBlob),
    Wrapped(WrappedKey),
}

impl RecoverySlot {
    pub(crate) fn from_cbor(bytes: &[u8]) -> Result<Self, VaultError> {
        match RecoveryBlob::from_cbor(bytes) {
            Ok(blob) => Ok(Self::Sealed(blob)),
            Err(error) => WrappedKey::from_cbor(bytes)
                .map(Self::Wrapped)
                .map_err(|_| error),
        }
    }

    pub(crate) fn open(&self, recovery_key: &RecoveryKey) -> Result<SymmetricKey, VaultError> {
        match self {
            Self::Sealed(blob) => blob.open(recovery_key),
            Self::Wrapped(wrapped) => wrapped.unwrap(
                &recovery_key.wrapping_key(),
                &WrapContext::UserKeyByRecovery,
            ),
        }
    }

    pub(crate) fn binds(&self, account: AccountId, epoch: u64) -> bool {
        match self {
            Self::Sealed(blob) => blob.account == account && blob.epoch == epoch,
            Self::Wrapped(_) => epoch == 0,
        }
    }
}

pub(crate) fn aad(account: AccountId, recovery_id: &Hash, epoch: u64) -> Vec<u8> {
    encode(&WireAad {
        epoch,
        account: ByteArray::new(account.0),
        recovery_id: ByteArray::new(*recovery_id),
    })
}

#[derive(Serialize, Deserialize)]
struct WireBlob {
    v: u64,
    ct: ByteArray<WRAPPED_KEY_LEN>,
    enc: ByteBuf,
    epoch: u64,
    suite: u64,
    account: ByteArray<ID_LEN>,
}

#[derive(Serialize)]
struct WireAad {
    epoch: u64,
    account: ByteArray<ID_LEN>,
    recovery_id: ByteArray<KEY_LEN>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(serde::Deserialize)]
    struct Vectors {
        recovery_key_hex: String,
        user_key_hex: String,
        account_id_hex: String,
        recovery_id_hex: String,
        epoch: u64,
        info: String,
        aad_hex: String,
        blob_hex: String,
    }

    fn array<const N: usize>(text: &str) -> [u8; N] {
        hex::decode(text).unwrap().try_into().unwrap()
    }

    fn vectors() -> Vectors {
        serde_json::from_str(include_str!(
            "../../../../../spec/vectors/vault/recovery-blob.json"
        ))
        .unwrap()
    }

    #[test]
    #[ignore]
    fn print_vectors() {
        let recovery_key = RecoveryKey::from_key(SymmetricKey::from_bytes([0x5e; KEY_LEN]));
        let account = AccountId([0x0a; ID_LEN]);
        let user_key = SymmetricKey::from_bytes([0x55; KEY_LEN]);
        let id = *recovery_key.recovery_id().as_bytes();
        let blob = RecoveryBlob::seal(
            &recovery_key.sealing_key().unwrap().public_key(),
            account,
            &id,
            3,
            &user_key,
        )
        .unwrap();
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "description": "Recovery copy of the User Key: HPKE base mode (DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305) to the Recovery Sealing Key HKDF(RK, \"astra/v1/recovery-seal\"), info \"astra/v1/recovery-blob\", aad canonical CBOR {epoch, account, recovery_id}; the slot is canonical CBOR {v, ct, enc, epoch, suite, account}. HPKE sealing is randomised, so blob_hex is one fixed seal that must open to user_key_hex",
                "confirmed_by": "AAD, slot layout and recovery_id rebuilt by the standard-library CBOR encoder and HKDF in spec/tools/check_vectors.py; the seal opened to user_key_hex by the RFC 9180 base-mode open in spec/tools/check_signatures.py, built on the Python cryptography package",
                "recovery_key_hex": hex::encode([0x5e; KEY_LEN]),
                "user_key_hex": hex::encode([0x55; KEY_LEN]),
                "account_id_hex": hex::encode(account.0),
                "recovery_id_hex": hex::encode(id),
                "epoch": 3,
                "info": "astra/v1/recovery-blob",
                "aad_hex": hex::encode(aad(account, &id, 3)),
                "blob_hex": hex::encode(blob),
            }))
            .unwrap()
        );
    }

    #[test]
    fn the_shared_blob_opens_only_for_its_recovery_key_account_and_epoch() {
        let vectors = vectors();
        let recovery_key =
            RecoveryKey::from_key(SymmetricKey::from_bytes(array(&vectors.recovery_key_hex)));
        let account = AccountId(array(&vectors.account_id_hex));
        let id: Hash = array(&vectors.recovery_id_hex);
        assert_eq!(*recovery_key.recovery_id().as_bytes(), id);
        assert_eq!(vectors.info.as_bytes(), RECOVERY_BLOB_INFO);
        assert_eq!(
            hex::encode(aad(account, &id, vectors.epoch)),
            vectors.aad_hex
        );
        let bytes = hex::decode(&vectors.blob_hex).unwrap();
        let blob = RecoveryBlob::from_cbor(&bytes).unwrap();
        assert_eq!(blob.to_cbor(), bytes);
        assert_eq!((blob.account, blob.epoch), (account, vectors.epoch));
        let user_key = blob.open(&recovery_key).unwrap();
        assert_eq!(
            user_key.user_key_id(),
            SymmetricKey::from_bytes(array(&vectors.user_key_hex)).user_key_id()
        );
        let other = RecoveryKey::from_key(SymmetricKey::from_bytes([0x5f; KEY_LEN]));
        assert!(blob.open(&other).is_err());
        for moved in [
            RecoveryBlob {
                epoch: vectors.epoch + 1,
                ..blob.clone()
            },
            RecoveryBlob {
                account: AccountId([0x0b; ID_LEN]),
                ..blob
            },
        ] {
            assert!(moved.open(&recovery_key).is_err());
        }
        assert!(matches!(
            RecoverySlot::from_cbor(&bytes),
            Ok(RecoverySlot::Sealed(_))
        ));
        let mut extra: ciborium::Value = ciborium::from_reader(&bytes[..]).unwrap();
        extra
            .as_map_mut()
            .unwrap()
            .push(("x".into(), ciborium::Value::Integer(1.into())));
        let mut extended = Vec::new();
        ciborium::into_writer(&extra, &mut extended).unwrap();
        assert!(RecoverySlot::from_cbor(&extended).is_err());
    }

    #[test]
    fn xwing_recovery_blob_round_trips_and_suite_one_still_opens() {
        let recovery_key = RecoveryKey::from_key(SymmetricKey::from_bytes([0x61; KEY_LEN]));
        let account = AccountId([0x0c; ID_LEN]);
        let user_key = SymmetricKey::from_bytes([0x77; KEY_LEN]);
        let id = *recovery_key.recovery_id().as_bytes();
        for suite in [Suite::One, Suite::Two] {
            let public = recovery_key
                .sealing_key_for_suite(suite)
                .unwrap()
                .public_key();
            let bytes = RecoveryBlob::seal(&public, account, &id, 5, &user_key).unwrap();
            let blob = RecoveryBlob::from_cbor(&bytes).unwrap();
            assert_eq!(blob.sealed.suite, suite);
            assert_eq!(blob.to_cbor(), bytes);
            let opened = blob.open(&recovery_key).unwrap();
            assert_eq!(opened.user_key_id(), user_key.user_key_id());
            assert!(
                blob.open(&RecoveryKey::from_key(SymmetricKey::from_bytes(
                    [0x62; KEY_LEN]
                )))
                .is_err()
            );
        }
    }
}

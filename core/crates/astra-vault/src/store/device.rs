use astra_crypto::{
    CryptoError, DeviceKeyKind, DeviceWrappingKey, SigningKey, SymmetricKey,
    unwrap_pair_with_device, unwrap_with_device, wrap_pair_with_device,
};
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteBuf, Bytes};

use crate::cbor::{decode_canonical, encode};
use crate::{DeviceId, FORMAT_VERSION, StoreId, VaultError, WrapContext};

const MAX_DEVICE_SLOT_LEN: usize = 64 * 1024;
pub(crate) const COMBINED_SLOT_VERSION: u64 = 2;

pub(crate) struct DeviceKeys {
    pub(crate) user_key: SymmetricKey,
    pub(crate) signer: SigningKey,
}

pub(crate) fn seal_keys(
    device_key: &dyn DeviceWrappingKey,
    device: DeviceId,
    store: StoreId,
    user_key: &SymmetricKey,
    signer: &SigningKey,
) -> Result<Vec<u8>, VaultError> {
    let kind = device_key.kind();
    let blob = wrap_pair_with_device(
        device_key,
        &combined_aad(device, store, kind),
        user_key,
        signer.seed(),
    )?;
    Ok(slot_to_cbor(COMBINED_SLOT_VERSION, kind, blob))
}

pub(crate) fn open_keys(
    device_key: &dyn DeviceWrappingKey,
    device: DeviceId,
    store: StoreId,
    slot: &[u8],
) -> Result<DeviceKeys, VaultError> {
    let (version, kind, blob) = decode(device_key, slot)?;
    if version != COMBINED_SLOT_VERSION {
        return Err(VaultError::UnsupportedVersion);
    }
    let (user_key, seed) =
        unwrap_pair_with_device(device_key, &combined_aad(device, store, kind), &blob)?;
    Ok(DeviceKeys {
        user_key,
        signer: SigningKey::from_seed(seed),
    })
}

pub(crate) fn slot_version(slot: &[u8]) -> Result<u64, VaultError> {
    Ok(decode_canonical::<WireDeviceSlot>(slot, MAX_DEVICE_SLOT_LEN)?.v)
}

pub(crate) fn open_legacy(
    device_key: &dyn DeviceWrappingKey,
    context: &WrapContext,
    slot: &[u8],
) -> Result<SymmetricKey, VaultError> {
    let (version, kind, blob) = decode(device_key, slot)?;
    if version != FORMAT_VERSION {
        return Err(VaultError::UnsupportedVersion);
    }
    Ok(unwrap_with_device(
        device_key,
        &slot_aad(FORMAT_VERSION, context, kind),
        &blob,
    )?)
}

fn decode(
    device_key: &dyn DeviceWrappingKey,
    slot: &[u8],
) -> Result<(u64, DeviceKeyKind, ByteBuf), VaultError> {
    let wire: WireDeviceSlot = decode_canonical(slot, MAX_DEVICE_SLOT_LEN)?;
    if wire.v != FORMAT_VERSION && wire.v != COMBINED_SLOT_VERSION {
        return Err(VaultError::UnsupportedVersion);
    }
    let kind = DeviceKeyKind::from_name(&wire.kind).ok_or(VaultError::InvalidField)?;
    if kind != device_key.kind() {
        return Err(VaultError::Crypto(CryptoError::DeviceKey));
    }
    Ok((wire.v, kind, wire.blob))
}

fn combined_aad(device: DeviceId, store: StoreId, kind: DeviceKeyKind) -> Vec<u8> {
    slot_aad(
        COMBINED_SLOT_VERSION,
        &WrapContext::DeviceSlot { device, store },
        kind,
    )
}

pub(crate) fn slot_aad(version: u64, context: &WrapContext, kind: DeviceKeyKind) -> Vec<u8> {
    encode(&WireSlotAad {
        v: version,
        kind: kind.name(),
        context: Bytes::new(&context.aad()),
    })
}

pub(crate) fn slot_to_cbor(version: u64, kind: DeviceKeyKind, blob: Vec<u8>) -> Vec<u8> {
    encode(&WireDeviceSlot {
        v: version,
        blob: ByteBuf::from(blob),
        kind: kind.name().to_owned(),
    })
}

#[derive(Serialize, Deserialize)]
struct WireDeviceSlot {
    v: u64,
    blob: ByteBuf,
    kind: String,
}

#[derive(Serialize)]
struct WireSlotAad<'a> {
    v: u64,
    kind: &'static str,
    context: &'a Bytes,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(serde::Deserialize)]
    struct Vectors {
        blob_hex: String,
        combined: Version,
        legacy: Version,
    }

    #[derive(serde::Deserialize)]
    struct Version {
        v: u64,
        context_hex: String,
        cases: Vec<Case>,
    }

    #[derive(serde::Deserialize)]
    struct Case {
        kind: String,
        aad_hex: String,
        slot_hex: String,
    }

    struct Refusing(DeviceKeyKind);

    impl DeviceWrappingKey for Refusing {
        fn kind(&self) -> DeviceKeyKind {
            self.0
        }

        fn wrap(&self, _: &[u8], _: &[u8]) -> Result<Vec<u8>, CryptoError> {
            Err(CryptoError::DeviceKey)
        }

        fn unwrap(&self, _: &[u8], _: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>, CryptoError> {
            Ok(zeroize::Zeroizing::new(vec![0; 64]))
        }
    }

    struct Short;

    impl DeviceWrappingKey for Short {
        fn kind(&self) -> DeviceKeyKind {
            DeviceKeyKind::Agreement
        }

        fn wrap(&self, _: &[u8], _: &[u8]) -> Result<Vec<u8>, CryptoError> {
            Err(CryptoError::DeviceKey)
        }

        fn unwrap(&self, _: &[u8], _: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>, CryptoError> {
            Ok(zeroize::Zeroizing::new(vec![0; 32]))
        }
    }

    const DEVICE: DeviceId =
        DeviceId(*b"\xd0\xd1\xd2\xd3\xd4\xd5\xd6\xd7\xd8\xd9\xda\xdb\xdc\xdd\xde\xdf");
    const STORE: StoreId =
        StoreId(*b"\x5a\x5b\x5c\x5d\x5e\x5f\x60\x61\x62\x63\x64\x65\x66\x67\x68\x69");

    #[test]
    fn slots_and_their_aad_match_the_shared_vectors() {
        let vectors: Vectors = serde_json::from_str(include_str!(
            "../../../../../spec/vectors/vault/device-slot.json"
        ))
        .unwrap();
        let versions = [
            (
                &vectors.combined,
                WrapContext::DeviceSlot {
                    device: DEVICE,
                    store: STORE,
                },
            ),
            (
                &vectors.legacy,
                WrapContext::UserKeyByDevice {
                    device: DEVICE,
                    store: STORE,
                },
            ),
        ];
        assert_eq!(vectors.combined.v, COMBINED_SLOT_VERSION);
        assert_eq!(vectors.legacy.v, FORMAT_VERSION);
        for (version, context) in versions {
            assert_eq!(hex::encode(context.aad()), version.context_hex);
            assert_eq!(version.cases.len(), 2);
            for case in &version.cases {
                let kind = DeviceKeyKind::from_name(&case.kind).unwrap();
                assert_eq!(
                    hex::encode(slot_aad(version.v, &context, kind)),
                    case.aad_hex
                );
                let slot = slot_to_cbor(version.v, kind, hex::decode(&vectors.blob_hex).unwrap());
                assert_eq!(hex::encode(&slot), case.slot_hex);
                assert_eq!(slot_version(&slot).unwrap(), version.v);
            }
        }
        assert_eq!(
            combined_aad(DEVICE, STORE, DeviceKeyKind::Wrapping),
            hex::decode(&vectors.combined.cases[0].aad_hex).unwrap()
        );
    }

    #[test]
    fn a_slot_opens_only_with_its_version_and_kind() {
        let combined = slot_to_cbor(COMBINED_SLOT_VERSION, DeviceKeyKind::Agreement, vec![1; 48]);
        let legacy = slot_to_cbor(FORMAT_VERSION, DeviceKeyKind::Agreement, vec![1; 48]);
        let agreement = Refusing(DeviceKeyKind::Agreement);
        let context = WrapContext::UserKeyByDevice {
            device: DEVICE,
            store: STORE,
        };
        assert_eq!(
            open_keys(&Refusing(DeviceKeyKind::Wrapping), DEVICE, STORE, &combined).err(),
            Some(VaultError::Crypto(CryptoError::DeviceKey))
        );
        assert!(open_keys(&agreement, DEVICE, STORE, &combined).is_ok());
        assert_eq!(
            open_keys(&Short, DEVICE, STORE, &combined).err(),
            Some(VaultError::Crypto(CryptoError::DeviceKey))
        );
        assert_eq!(
            open_keys(&agreement, DEVICE, STORE, &legacy).err(),
            Some(VaultError::UnsupportedVersion)
        );
        assert_eq!(
            open_legacy(&agreement, &context, &combined).err(),
            Some(VaultError::UnsupportedVersion)
        );
        let newer = slot_to_cbor(
            COMBINED_SLOT_VERSION + 1,
            DeviceKeyKind::Agreement,
            vec![1; 48],
        );
        assert_eq!(
            open_keys(&agreement, DEVICE, STORE, &newer).err(),
            Some(VaultError::UnsupportedVersion)
        );
        let unknown = encode(&WireDeviceSlot {
            v: COMBINED_SLOT_VERSION,
            blob: ByteBuf::from(vec![1; 48]),
            kind: "other".to_owned(),
        });
        assert_eq!(
            open_keys(&agreement, DEVICE, STORE, &unknown).err(),
            Some(VaultError::InvalidField)
        );
        assert_ne!(
            combined_aad(DEVICE, STORE, DeviceKeyKind::Wrapping),
            slot_aad(FORMAT_VERSION, &context, DeviceKeyKind::Wrapping)
        );
        assert_ne!(
            combined_aad(DEVICE, STORE, DeviceKeyKind::Wrapping),
            combined_aad(DEVICE, STORE, DeviceKeyKind::Agreement)
        );
    }
}

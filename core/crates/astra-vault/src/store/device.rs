use astra_crypto::{
    CryptoError, DeviceKeyKind, DeviceWrappingKey, SymmetricKey, unwrap_with_device,
    wrap_with_device,
};
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteBuf, Bytes};

use crate::cbor::{decode_canonical, encode};
use crate::{FORMAT_VERSION, VaultError, WrapContext};

const MAX_DEVICE_SLOT_LEN: usize = 64 * 1024;

pub(crate) fn seal(
    device_key: &dyn DeviceWrappingKey,
    context: &WrapContext,
    key: &SymmetricKey,
) -> Result<Vec<u8>, VaultError> {
    let kind = device_key.kind();
    let blob = wrap_with_device(device_key, &slot_aad(context, kind), key)?;
    Ok(slot_to_cbor(kind, blob))
}

pub(crate) fn open(
    device_key: &dyn DeviceWrappingKey,
    context: &WrapContext,
    slot: &[u8],
) -> Result<SymmetricKey, VaultError> {
    let wire: WireDeviceSlot = decode_canonical(slot, MAX_DEVICE_SLOT_LEN)?;
    if wire.v != FORMAT_VERSION {
        return Err(VaultError::UnsupportedVersion);
    }
    let kind = DeviceKeyKind::from_name(&wire.kind).ok_or(VaultError::InvalidField)?;
    if kind != device_key.kind() {
        return Err(VaultError::Crypto(CryptoError::DeviceKey));
    }
    Ok(unwrap_with_device(
        device_key,
        &slot_aad(context, kind),
        &wire.blob,
    )?)
}

pub(crate) fn slot_aad(context: &WrapContext, kind: DeviceKeyKind) -> Vec<u8> {
    encode(&WireSlotAad {
        v: FORMAT_VERSION,
        kind: kind.name(),
        context: Bytes::new(&context.aad()),
    })
}

pub(crate) fn slot_to_cbor(kind: DeviceKeyKind, blob: Vec<u8>) -> Vec<u8> {
    encode(&WireDeviceSlot {
        v: FORMAT_VERSION,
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
    use crate::{DeviceId, StoreId};

    #[derive(serde::Deserialize)]
    struct Vectors {
        context_hex: String,
        blob_hex: String,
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
            Ok(zeroize::Zeroizing::new(vec![0; 32]))
        }
    }

    fn context() -> WrapContext {
        WrapContext::UserKeyByDevice {
            device: DeviceId(*b"\xd0\xd1\xd2\xd3\xd4\xd5\xd6\xd7\xd8\xd9\xda\xdb\xdc\xdd\xde\xdf"),
            store: StoreId(*b"\x5a\x5b\x5c\x5d\x5e\x5f\x60\x61\x62\x63\x64\x65\x66\x67\x68\x69"),
        }
    }

    #[test]
    fn slots_and_their_aad_match_the_shared_vectors() {
        let vectors: Vectors = serde_json::from_str(include_str!(
            "../../../../../spec/vectors/vault/device-slot.json"
        ))
        .unwrap();
        assert_eq!(hex::encode(context().aad()), vectors.context_hex);
        assert_eq!(vectors.cases.len(), 2);
        for case in &vectors.cases {
            let kind = DeviceKeyKind::from_name(&case.kind).unwrap();
            assert_eq!(hex::encode(slot_aad(&context(), kind)), case.aad_hex);
            let slot = slot_to_cbor(kind, hex::decode(&vectors.blob_hex).unwrap());
            assert_eq!(hex::encode(&slot), case.slot_hex);
        }
    }

    #[test]
    fn a_slot_opens_only_with_its_version_and_kind() {
        let slot = slot_to_cbor(DeviceKeyKind::Agreement, vec![1; 48]);
        assert_eq!(
            open(&Refusing(DeviceKeyKind::Wrapping), &context(), &slot).err(),
            Some(VaultError::Crypto(CryptoError::DeviceKey))
        );
        assert!(open(&Refusing(DeviceKeyKind::Agreement), &context(), &slot).is_ok());
        let newer = encode(&WireDeviceSlot {
            v: FORMAT_VERSION + 1,
            blob: ByteBuf::from(vec![1; 48]),
            kind: "agreement".to_owned(),
        });
        assert_eq!(
            open(&Refusing(DeviceKeyKind::Agreement), &context(), &newer).err(),
            Some(VaultError::UnsupportedVersion)
        );
        let unknown = encode(&WireDeviceSlot {
            v: FORMAT_VERSION,
            blob: ByteBuf::from(vec![1; 48]),
            kind: "other".to_owned(),
        });
        assert_eq!(
            open(&Refusing(DeviceKeyKind::Agreement), &context(), &unknown).err(),
            Some(VaultError::InvalidField)
        );
        assert_ne!(
            slot_aad(&context(), DeviceKeyKind::Wrapping),
            slot_aad(&context(), DeviceKeyKind::Agreement)
        );
    }
}

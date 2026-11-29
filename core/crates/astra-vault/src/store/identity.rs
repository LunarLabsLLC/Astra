use astra_crypto::{DeviceWrappingKey, SigningKey};
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};

use crate::cbor::{decode_canonical, encode};
use crate::{DeviceId, ID_LEN, StoreId, VaultError, WrapContext};

const MAX_SLOT_LEN: usize = 64 * 1024;

pub(crate) fn store_to_cbor(store: StoreId) -> Vec<u8> {
    encode(&WireStore {
        store: ByteArray::new(store.0),
    })
}

pub(crate) fn store_from_cbor(bytes: &[u8]) -> Result<StoreId, VaultError> {
    let wire: WireStore = decode_canonical(bytes, MAX_SLOT_LEN)?;
    Ok(StoreId(wire.store.into_array()))
}

pub(crate) struct StoredIdentity {
    pub(crate) device: DeviceId,
    legacy_key: Option<Vec<u8>>,
}

impl StoredIdentity {
    pub(crate) fn to_cbor(device: DeviceId) -> Vec<u8> {
        encode(&WireIdentity {
            device: ByteArray::new(device.0),
        })
    }

    pub(crate) fn from_cbor(bytes: &[u8]) -> Result<Self, VaultError> {
        if let Ok(wire) = decode_canonical::<WireIdentity>(bytes, MAX_SLOT_LEN) {
            return Ok(Self {
                device: DeviceId(wire.device.into_array()),
                legacy_key: None,
            });
        }
        let wire: WireLegacyIdentity = decode_canonical(bytes, MAX_SLOT_LEN)?;
        Ok(Self {
            device: DeviceId(wire.device.into_array()),
            legacy_key: Some(wire.key.into_vec()),
        })
    }

    pub(crate) fn open_legacy(
        &self,
        device_key: &dyn DeviceWrappingKey,
    ) -> Result<SigningKey, VaultError> {
        let key = self.legacy_key.as_ref().ok_or(VaultError::NotFound)?;
        let seed = super::device::open_legacy(
            device_key,
            &WrapContext::DeviceSigningKey {
                device: self.device,
            },
            key,
        )?;
        Ok(SigningKey::from_seed(seed))
    }
}

#[derive(Serialize, Deserialize)]
struct WireStore {
    store: ByteArray<ID_LEN>,
}

#[derive(Serialize, Deserialize)]
struct WireIdentity {
    device: ByteArray<ID_LEN>,
}

#[derive(Serialize, Deserialize)]
struct WireLegacyIdentity {
    key: ByteBuf,
    device: ByteArray<ID_LEN>,
}

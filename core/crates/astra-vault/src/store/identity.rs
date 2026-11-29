use std::collections::BTreeMap;

use astra_crypto::{
    DeviceWrappingKey, PUBLIC_KEY_LEN, Purpose, SigningKey, SymmetricKey, VerifyingKey,
    unwrap_with_device, wrap_with_device,
};
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};

use crate::cbor::{decode_canonical, encode};
use crate::{DeviceId, ID_LEN, StoreId, VaultError, VaultId, WrapContext, WrappedKey};

const MAX_SLOT_LEN: usize = 64 * 1024;

pub(crate) struct StoreMeta {
    pub(crate) store: StoreId,
    pub(crate) personal: VaultId,
}

impl StoreMeta {
    pub(crate) fn to_cbor(&self) -> Vec<u8> {
        encode(&WireStore {
            store: ByteArray::new(self.store.0),
            personal: ByteArray::new(self.personal.0),
        })
    }

    pub(crate) fn from_cbor(bytes: &[u8]) -> Result<Self, VaultError> {
        let wire: WireStore = decode_canonical(bytes, MAX_SLOT_LEN)?;
        Ok(Self {
            store: StoreId(wire.store.into_array()),
            personal: VaultId(wire.personal.into_array()),
        })
    }
}

pub(crate) struct StoredIdentity {
    pub(crate) device: DeviceId,
    key: Option<Vec<u8>>,
}

impl StoredIdentity {
    pub(crate) fn seal(
        device: DeviceId,
        signer: &SigningKey,
        device_key: Option<&dyn DeviceWrappingKey>,
    ) -> Result<Vec<u8>, VaultError> {
        let key = device_key
            .map(|device_key| {
                wrap_with_device(
                    device_key,
                    &WrapContext::DeviceSigningKey { device }.aad(),
                    signer.seed(),
                )
            })
            .transpose()?;
        Ok(encode(&WireIdentity {
            key: key.map(ByteBuf::from),
            device: ByteArray::new(device.0),
        }))
    }

    pub(crate) fn from_cbor(bytes: &[u8]) -> Result<Self, VaultError> {
        let wire: WireIdentity = decode_canonical(bytes, MAX_SLOT_LEN)?;
        Ok(Self {
            device: DeviceId(wire.device.into_array()),
            key: wire.key.map(ByteBuf::into_vec),
        })
    }

    pub(crate) fn open(
        &self,
        device_key: Option<&dyn DeviceWrappingKey>,
    ) -> Result<Option<SigningKey>, VaultError> {
        let (Some(key), Some(device_key)) = (&self.key, device_key) else {
            return Ok(None);
        };
        let seed = unwrap_with_device(
            device_key,
            &WrapContext::DeviceSigningKey {
                device: self.device,
            }
            .aad(),
            key,
        )?;
        Ok(Some(SigningKey::from_seed(seed)))
    }
}

pub(crate) fn seal_signers(
    user_key: &SymmetricKey,
    signers: &BTreeMap<DeviceId, VerifyingKey>,
) -> Result<Vec<u8>, VaultError> {
    let wrapping = user_key.derive(Purpose::KeyWrap);
    let wire = signers
        .iter()
        .map(|(device, key)| {
            Ok(WireSigner {
                key: ByteBuf::from(
                    WrappedKey::seal_bytes(
                        &wrapping,
                        &WrapContext::DeviceSigner { device: *device },
                        &key.to_bytes(),
                    )?
                    .to_cbor(),
                ),
                device: ByteArray::new(device.0),
            })
        })
        .collect::<Result<Vec<_>, VaultError>>()?;
    let bytes = encode(&wire);
    if bytes.len() > MAX_SLOT_LEN {
        return Err(VaultError::TooLarge);
    }
    Ok(bytes)
}

pub(crate) fn open_signers(
    user_key: &SymmetricKey,
    bytes: &[u8],
) -> Result<BTreeMap<DeviceId, VerifyingKey>, VaultError> {
    let wrapping = user_key.derive(Purpose::KeyWrap);
    let wire: Vec<WireSigner> = decode_canonical(bytes, MAX_SLOT_LEN)?;
    let mut signers = BTreeMap::new();
    for signer in wire {
        let device = DeviceId(signer.device.into_array());
        let public: [u8; PUBLIC_KEY_LEN] = WrappedKey::from_cbor(&signer.key)?
            .open_bytes(&wrapping, &WrapContext::DeviceSigner { device })?;
        if signers
            .insert(device, VerifyingKey::from_bytes(&public)?)
            .is_some()
        {
            return Err(VaultError::NonCanonical);
        }
    }
    Ok(signers)
}

#[derive(Serialize, Deserialize)]
struct WireStore {
    store: ByteArray<ID_LEN>,
    personal: ByteArray<ID_LEN>,
}

#[derive(Serialize, Deserialize)]
struct WireIdentity {
    #[serde(skip_serializing_if = "Option::is_none")]
    key: Option<ByteBuf>,
    device: ByteArray<ID_LEN>,
}

#[derive(Serialize, Deserialize)]
struct WireSigner {
    key: ByteBuf,
    device: ByteArray<ID_LEN>,
}

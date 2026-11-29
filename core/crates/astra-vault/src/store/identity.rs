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
const BY_DEVICE: &str = "device";
const BY_USER_KEY: &str = "user-key";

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
    by_device: bool,
    key: Vec<u8>,
}

impl StoredIdentity {
    pub(crate) fn seal(
        device: DeviceId,
        signer: &SigningKey,
        user_key: &SymmetricKey,
        device_key: Option<&dyn DeviceWrappingKey>,
    ) -> Result<Vec<u8>, VaultError> {
        let context = WrapContext::DeviceSigningKey { device };
        let (wrapping, key) = match device_key {
            Some(device_key) => (
                BY_DEVICE,
                wrap_with_device(device_key, &context.aad(), signer.seed())?,
            ),
            None => (
                BY_USER_KEY,
                WrappedKey::wrap(&user_key.derive(Purpose::KeyWrap), &context, signer.seed())?
                    .to_cbor(),
            ),
        };
        Ok(encode(&WireIdentity {
            key: ByteBuf::from(key),
            device: ByteArray::new(device.0),
            wrapping: wrapping.to_owned(),
        }))
    }

    pub(crate) fn from_cbor(bytes: &[u8]) -> Result<Self, VaultError> {
        let wire: WireIdentity = decode_canonical(bytes, MAX_SLOT_LEN)?;
        let by_device = match wire.wrapping.as_str() {
            BY_DEVICE => true,
            BY_USER_KEY => false,
            _ => return Err(VaultError::InvalidField),
        };
        Ok(Self {
            device: DeviceId(wire.device.into_array()),
            by_device,
            key: wire.key.into_vec(),
        })
    }

    pub(crate) fn open(
        &self,
        user_key: &SymmetricKey,
        device_key: Option<&dyn DeviceWrappingKey>,
    ) -> Result<Option<SigningKey>, VaultError> {
        let context = WrapContext::DeviceSigningKey {
            device: self.device,
        };
        let seed = match (self.by_device, device_key) {
            (true, None) => return Ok(None),
            (true, Some(device_key)) => unwrap_with_device(device_key, &context.aad(), &self.key)?,
            (false, _) => WrappedKey::from_cbor(&self.key)?
                .unwrap(&user_key.derive(Purpose::KeyWrap), &context)?,
        };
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
    Ok(encode(&wire))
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
    key: ByteBuf,
    device: ByteArray<ID_LEN>,
    wrapping: String,
}

#[derive(Serialize, Deserialize)]
struct WireSigner {
    key: ByteBuf,
    device: ByteArray<ID_LEN>,
}

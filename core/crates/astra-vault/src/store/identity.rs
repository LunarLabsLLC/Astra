use std::collections::BTreeMap;

use astra_crypto::{
    DeviceWrappingKey, NONCE_LEN, Nonce, PUBLIC_KEY_LEN, Purpose, SigningKey, SymmetricKey,
    VerifyingKey,
};
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};

use crate::cbor::{decode_canonical, encode};
use crate::{DeviceId, FORMAT_VERSION, ID_LEN, StoreId, VaultError, VaultId, WrapContext};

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

    #[cfg(test)]
    pub(crate) fn legacy_to_cbor(device: DeviceId, key: Vec<u8>) -> Vec<u8> {
        encode(&WireLegacyIdentity {
            key: ByteBuf::from(key),
            device: ByteArray::new(device.0),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Chain {
    pub(crate) personal: VaultId,
    pub(crate) generation: u64,
    pub(crate) signers: BTreeMap<DeviceId, VerifyingKey>,
    pub(crate) heads: BTreeMap<VaultId, (DeviceId, u64)>,
}

impl Chain {
    pub(crate) fn new(personal: VaultId) -> Self {
        Self {
            personal,
            generation: 0,
            signers: BTreeMap::new(),
            heads: BTreeMap::new(),
        }
    }

    pub(crate) fn seal(
        &self,
        user_key: &SymmetricKey,
        store: StoreId,
    ) -> Result<Vec<u8>, VaultError> {
        let nonce = Nonce::generate()?;
        let ciphertext = astra_crypto::encrypt(
            &user_key.derive(Purpose::KeyWrap),
            &nonce,
            &chain_aad(store, self.generation),
            &self.contents(),
        )?;
        let bytes = encode(&WireChain {
            v: FORMAT_VERSION,
            ct: ByteBuf::from(ciphertext),
            nonce: ByteArray::new(*nonce.as_bytes()),
            generation: self.generation,
        });
        if bytes.len() > MAX_SLOT_LEN {
            return Err(VaultError::TooLarge);
        }
        Ok(bytes)
    }

    pub(crate) fn open(
        user_key: &SymmetricKey,
        store: StoreId,
        bytes: &[u8],
    ) -> Result<Self, VaultError> {
        let wire: WireChain = decode_canonical(bytes, MAX_SLOT_LEN)?;
        if wire.v != FORMAT_VERSION {
            return Err(VaultError::UnsupportedVersion);
        }
        let plaintext = astra_crypto::decrypt(
            &user_key.derive(Purpose::KeyWrap),
            &Nonce::from_bytes(wire.nonce.into_array()),
            &chain_aad(store, wire.generation),
            &wire.ct,
        )?;
        let contents: WireContents = decode_canonical(plaintext.as_bytes(), MAX_SLOT_LEN)?;
        let mut chain = Self::new(VaultId(contents.personal.into_array()));
        chain.generation = wire.generation;
        for signer in contents.signers {
            chain.signers.insert(
                DeviceId(signer.device.into_array()),
                VerifyingKey::from_bytes(&signer.key.into_array())?,
            );
        }
        for head in contents.heads {
            chain.heads.insert(
                VaultId(head.vault.into_array()),
                (DeviceId(head.device.into_array()), head.counter),
            );
        }
        if chain.contents() != plaintext.as_bytes() {
            return Err(VaultError::NonCanonical);
        }
        Ok(chain)
    }

    fn contents(&self) -> Vec<u8> {
        encode(&WireContents {
            heads: self
                .heads
                .iter()
                .map(|(vault, (device, counter))| WireHead {
                    vault: ByteArray::new(vault.0),
                    device: ByteArray::new(device.0),
                    counter: *counter,
                })
                .collect(),
            signers: self
                .signers
                .iter()
                .map(|(device, key)| WireSigner {
                    key: ByteArray::new(key.to_bytes()),
                    device: ByteArray::new(device.0),
                })
                .collect(),
            personal: ByteArray::new(self.personal.0),
        })
    }
}

fn chain_aad(store: StoreId, generation: u64) -> Vec<u8> {
    WrapContext::SignerChain { store, generation }.aad()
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

#[derive(Serialize, Deserialize)]
struct WireChain {
    v: u64,
    ct: ByteBuf,
    nonce: ByteArray<NONCE_LEN>,
    generation: u64,
}

#[derive(Serialize, Deserialize)]
struct WireContents {
    heads: Vec<WireHead>,
    signers: Vec<WireSigner>,
    personal: ByteArray<ID_LEN>,
}

#[derive(Serialize, Deserialize)]
struct WireHead {
    vault: ByteArray<ID_LEN>,
    device: ByteArray<ID_LEN>,
    counter: u64,
}

#[derive(Serialize, Deserialize)]
struct WireSigner {
    key: ByteArray<PUBLIC_KEY_LEN>,
    device: ByteArray<ID_LEN>,
}

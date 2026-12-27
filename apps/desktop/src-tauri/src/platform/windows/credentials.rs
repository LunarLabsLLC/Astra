use std::collections::HashMap;
use std::sync::Arc;

use astra_crypto::KEY_LEN;
use keyring_core::{CredentialStore, Entry, Error};
use windows_native_keyring_store::Store;
use zeroize::Zeroizing;

use crate::app::{DeviceKey, Keystore, KeystoreError, decode_anchor, encode_anchor};

const SERVICE: &str = "gg.scala.astra";
const DEVICE_KEY: &str = "device-wrapping-key";
const ANCHOR: &str = "freshness-anchor";

pub struct CredentialManager;

fn entry(purpose: &str, name: &str) -> Result<Entry, KeystoreError> {
    let store: Arc<CredentialStore> = Store::new().map_err(|_| KeystoreError::Unavailable)?;
    let target = format!("{SERVICE}/{purpose}/{name}");
    Entry::new_in_store_with_modifiers(
        &store,
        SERVICE,
        name,
        &HashMap::from([("target", target.as_str()), ("persistence", "Local")]),
    )
    .map_err(|_| KeystoreError::Failed)
}

fn read(entry: &Entry) -> Result<Option<Zeroizing<Vec<u8>>>, KeystoreError> {
    match entry.get_secret() {
        Ok(secret) => Ok(Some(Zeroizing::new(secret))),
        Err(Error::NoEntry) => Ok(None),
        Err(_) => Err(KeystoreError::Failed),
    }
}

impl Keystore for CredentialManager {
    fn available(&self) -> bool {
        entry(DEVICE_KEY, "probe").is_ok_and(|entry| read(&entry).is_ok())
    }

    fn create(&self, binding: &str) -> Result<DeviceKey, KeystoreError> {
        let entry = entry(DEVICE_KEY, binding)?;
        if read(&entry)?.is_some() {
            return Err(KeystoreError::Exists);
        }
        let secret = DeviceKey::generate_secret()?;
        entry
            .set_secret(secret.as_slice())
            .map_err(|_| KeystoreError::Failed)?;
        match read(&entry) {
            Ok(Some(stored)) if stored.as_slice() == secret.as_slice() => {
                DeviceKey::from_secret(&stored)
            }
            _ => {
                self.remove(binding);
                Err(KeystoreError::Failed)
            }
        }
    }

    fn load(&self, binding: &str) -> Result<DeviceKey, KeystoreError> {
        let secret = read(&entry(DEVICE_KEY, binding)?)?.ok_or(KeystoreError::Missing)?;
        DeviceKey::from_secret(&secret)
    }

    fn remove(&self, binding: &str) {
        let _ = entry(DEVICE_KEY, binding).map(|entry| entry.delete_credential());
    }

    fn read_anchor(&self, store: &str) -> Result<Option<(u64, [u8; KEY_LEN])>, KeystoreError> {
        read(&entry(ANCHOR, store)?)?
            .map(|bytes| decode_anchor(&bytes).ok_or(KeystoreError::Failed))
            .transpose()
    }

    fn write_anchor(
        &self,
        store: &str,
        generation: u64,
        digest: &[u8; KEY_LEN],
    ) -> Result<(), KeystoreError> {
        entry(ANCHOR, store)?
            .set_secret(&encode_anchor(generation, digest))
            .map_err(|_| KeystoreError::Failed)?;
        match self.read_anchor(store)? {
            Some(found) if found == (generation, *digest) => Ok(()),
            _ => Err(KeystoreError::Failed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BINDING: &str = "test-0123456789abcdef";

    #[test]
    fn a_device_key_is_created_once_loaded_and_removed() {
        let manager = CredentialManager;
        manager.remove(BINDING);
        assert!(manager.available());
        assert_eq!(manager.load(BINDING).err(), Some(KeystoreError::Missing));
        manager.create(BINDING).unwrap();
        assert_eq!(manager.create(BINDING).err(), Some(KeystoreError::Exists));
        manager.load(BINDING).unwrap();
        let attributes = entry(DEVICE_KEY, BINDING)
            .unwrap()
            .get_attributes()
            .unwrap();
        assert_eq!(attributes["persistence"], "Local");
        manager.remove(BINDING);
        assert_eq!(manager.load(BINDING).err(), Some(KeystoreError::Missing));
    }

    #[test]
    fn an_anchor_round_trips() {
        let manager = CredentialManager;
        let clear = || entry(ANCHOR, BINDING).unwrap().delete_credential();
        let _ = clear();
        assert_eq!(manager.read_anchor(BINDING).unwrap(), None);
        for (generation, digest) in [(4, [7; KEY_LEN]), (5, [9; KEY_LEN])] {
            manager.write_anchor(BINDING, generation, &digest).unwrap();
            assert_eq!(
                manager.read_anchor(BINDING).unwrap(),
                Some((generation, digest))
            );
        }
        clear().unwrap();
        assert_eq!(manager.read_anchor(BINDING).unwrap(), None);
    }
}

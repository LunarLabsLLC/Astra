use std::collections::HashMap;
use std::future::Future;
use std::time::Duration;

use astra_crypto::KEY_LEN;

use crate::app::{DeviceKey, Keystore, KeystoreError};

const LABEL: &str = "Astra device key";
const ANCHOR_LABEL: &str = "Astra freshness anchor";
const ANCHOR_LEN: usize = 8 + KEY_LEN;
const PROBE: Duration = Duration::from_secs(5);
const PROMPT: Duration = Duration::from_secs(120);

pub struct SecretService;

fn attributes(binding: &str) -> HashMap<&'static str, &str> {
    HashMap::from([
        ("application", "gg.scala.astra"),
        ("purpose", "device-wrapping-key"),
        ("vault", binding),
    ])
}

enum Found {
    None,
    One(oo7::Secret),
    Several,
}

fn run<T>(
    limit: Duration,
    work: impl Future<Output = Result<T, oo7::Error>>,
) -> Result<T, KeystoreError> {
    tauri::async_runtime::block_on(async {
        match tokio::time::timeout(limit, work).await {
            Ok(Ok(value)) => Ok(value),
            Ok(Err(_)) => Err(KeystoreError::Failed),
            Err(_) => Err(KeystoreError::Unavailable),
        }
    })
}

async fn open() -> Result<oo7::Keyring, oo7::Error> {
    let keyring = oo7::Keyring::new().await?;
    keyring.unlock().await?;
    Ok(keyring)
}

impl Keystore for SecretService {
    fn available(&self) -> bool {
        run(PROBE, oo7::Keyring::new()).is_ok()
    }

    fn create(&self, binding: &str) -> Result<DeviceKey, KeystoreError> {
        let secret = DeviceKey::generate_secret()?;
        let stored = secret.to_vec();
        let attributes = attributes(binding);
        let read = run(PROMPT, async move {
            let keyring = open().await?;
            if !keyring.search_items(&attributes).await?.is_empty() {
                return Ok(None);
            }
            keyring
                .create_item(LABEL, &attributes, stored, false)
                .await?;
            find(&keyring, &attributes).await.map(Some)
        })?;
        match read {
            None => Err(KeystoreError::Exists),
            Some(Found::One(read)) if read.as_ref() == secret.as_slice() => {
                DeviceKey::from_secret(&read)
            }
            Some(_) => {
                self.remove(binding);
                Err(KeystoreError::Failed)
            }
        }
    }

    fn load(&self, binding: &str) -> Result<DeviceKey, KeystoreError> {
        let attributes = attributes(binding);
        let found = run(PROMPT, async move {
            let keyring = open().await?;
            find(&keyring, &attributes).await
        })?;
        match found {
            Found::One(secret) => DeviceKey::from_secret(&secret),
            Found::None => Err(KeystoreError::Missing),
            Found::Several => Err(KeystoreError::Failed),
        }
    }

    fn remove(&self, binding: &str) {
        let attributes = attributes(binding);
        let _ = run(PROMPT, async move {
            let keyring = open().await?;
            keyring.delete(&attributes).await
        });
    }

    fn read_anchor(&self, store: &str) -> Result<Option<(u64, [u8; KEY_LEN])>, KeystoreError> {
        let attributes = anchor_attributes(store);
        run_anchor(async move {
            let keyring = open().await.map_err(|_| KeystoreError::Failed)?;
            load_anchor(&keyring, &attributes).await
        })
    }

    fn write_anchor(
        &self,
        store: &str,
        generation: u64,
        digest: &[u8; KEY_LEN],
    ) -> Result<(), KeystoreError> {
        let attributes = anchor_attributes(store);
        let secret = encode_anchor(generation, digest);
        let expected = decode_anchor(&secret).ok_or(KeystoreError::Failed)?;
        run_anchor(async move {
            let keyring = open().await.map_err(|_| KeystoreError::Failed)?;
            let items = keyring
                .search_items(&attributes)
                .await
                .map_err(|_| KeystoreError::Failed)?;
            match items.as_slice() {
                [] => {
                    keyring
                        .create_item(ANCHOR_LABEL, &attributes, secret.clone(), false)
                        .await
                        .map_err(|_| KeystoreError::Failed)?;
                }
                [item] => {
                    item.set_secret(secret.clone())
                        .await
                        .map_err(|_| KeystoreError::Failed)?;
                }
                _ => return Err(KeystoreError::Failed),
            }
            match load_anchor(&keyring, &attributes).await? {
                Some(found) if found == expected => Ok(()),
                _ => Err(KeystoreError::Failed),
            }
        })
    }
}

#[cfg(test)]
impl SecretService {
    fn delete_anchor(&self, store: &str) -> Result<(), KeystoreError> {
        let attributes = anchor_attributes(store);
        run_anchor(async move {
            let keyring = open().await.map_err(|_| KeystoreError::Failed)?;
            keyring
                .delete(&attributes)
                .await
                .map_err(|_| KeystoreError::Failed)
        })
    }
}

fn anchor_attributes(store: &str) -> HashMap<&'static str, &str> {
    HashMap::from([
        ("application", "gg.scala.astra"),
        ("purpose", "freshness-anchor"),
        ("store", store),
    ])
}

fn encode_anchor(generation: u64, digest: &[u8; KEY_LEN]) -> Vec<u8> {
    let mut bytes = generation.to_be_bytes().to_vec();
    bytes.extend(digest);
    bytes
}

fn decode_anchor(bytes: &[u8]) -> Option<(u64, [u8; KEY_LEN])> {
    if bytes.len() != ANCHOR_LEN {
        return None;
    }
    let (generation, digest) = bytes.split_first_chunk::<8>()?;
    let digest: [u8; KEY_LEN] = digest.try_into().ok()?;
    Some((u64::from_be_bytes(*generation), digest))
}

fn run_anchor<T>(work: impl Future<Output = Result<T, KeystoreError>>) -> Result<T, KeystoreError> {
    tauri::async_runtime::block_on(async {
        match tokio::time::timeout(PROMPT, work).await {
            Ok(result) => result,
            Err(_) => Err(KeystoreError::Unavailable),
        }
    })
}

async fn load_anchor(
    keyring: &oo7::Keyring,
    attributes: &HashMap<&'static str, &str>,
) -> Result<Option<(u64, [u8; KEY_LEN])>, KeystoreError> {
    let items = keyring
        .search_items(attributes)
        .await
        .map_err(|_| KeystoreError::Failed)?;
    match items.as_slice() {
        [] => Ok(None),
        [item] => {
            let secret = item.secret().await.map_err(|_| KeystoreError::Failed)?;
            decode_anchor(secret.as_ref())
                .map(Some)
                .ok_or(KeystoreError::Failed)
        }
        _ => Err(KeystoreError::Failed),
    }
}

async fn find(
    keyring: &oo7::Keyring,
    attributes: &HashMap<&'static str, &str>,
) -> Result<Found, oo7::Error> {
    let items = keyring.search_items(attributes).await?;
    Ok(match items.as_slice() {
        [] => Found::None,
        [item] => Found::One(item.secret().await?),
        _ => Found::Several,
    })
}

#[cfg(test)]
mod tests {
    use super::SecretService;
    use crate::app::Keystore;

    #[test]
    fn a_secret_service_anchor_round_trips() {
        if std::env::var_os("ASTRA_ANCHOR_BUS").is_none() {
            return;
        }
        let service = SecretService;
        let store = "0123456789abcdef0123456789abcdef";
        let _ = service.delete_anchor(store);
        let first = [7; 32];
        service.write_anchor(store, 4, &first).unwrap();
        assert_eq!(service.read_anchor(store).unwrap(), Some((4, first)));
        let second = [9; 32];
        service.write_anchor(store, 5, &second).unwrap();
        assert_eq!(service.read_anchor(store).unwrap(), Some((5, second)));
        service.delete_anchor(store).unwrap();
        assert_eq!(service.read_anchor(store).unwrap(), None);
    }
}

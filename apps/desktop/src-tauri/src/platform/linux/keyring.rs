use std::collections::HashMap;
use std::future::Future;
use std::time::Duration;

use crate::app::{DeviceKey, Keystore, KeystoreError};

const LABEL: &str = "Astra device key";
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

use std::collections::HashMap;
use std::future::Future;
use std::time::Duration;

use crate::app::{DeviceKey, Keystore, KeystoreError};

const LABEL: &str = "Astra device key";
const PROBE: Duration = Duration::from_secs(5);
const PROMPT: Duration = Duration::from_secs(120);

pub struct SecretService;

fn attributes() -> HashMap<&'static str, &'static str> {
    HashMap::from([
        ("application", "gg.scala.astra"),
        ("purpose", "device-wrapping-key"),
    ])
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

    fn create(&self) -> Result<DeviceKey, KeystoreError> {
        let secret = DeviceKey::generate_secret()?;
        let stored = secret.to_vec();
        let read = run(PROMPT, async move {
            let keyring = open().await?;
            keyring
                .create_item(LABEL, &attributes(), stored, true)
                .await?;
            let items = keyring.search_items(&attributes()).await?;
            match items.as_slice() {
                [item] => Ok(Some(item.secret().await?)),
                _ => Ok(None),
            }
        })?;
        match read {
            Some(read) if read.as_ref() == secret.as_slice() => DeviceKey::from_secret(&read),
            _ => {
                self.remove();
                Err(KeystoreError::Failed)
            }
        }
    }

    fn load(&self) -> Result<DeviceKey, KeystoreError> {
        let secret = run(PROMPT, async {
            let keyring = open().await?;
            let items = keyring.search_items(&attributes()).await?;
            match items.first() {
                Some(item) => Ok(Some(item.secret().await?)),
                None => Ok(None),
            }
        })?;
        DeviceKey::from_secret(&secret.ok_or(KeystoreError::Missing)?)
    }

    fn remove(&self) {
        let _ = run(PROMPT, async {
            let keyring = open().await?;
            keyring.delete(&attributes()).await
        });
    }
}

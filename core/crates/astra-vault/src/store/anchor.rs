use std::sync::Arc;

use astra_crypto::{KEY_LEN, sha256};

use crate::{ID_LEN, StoreId, VaultError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnchorStamp {
    pub generation: u64,
    pub digest: [u8; KEY_LEN],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnchorWarning {
    Recreated,
}

pub trait FreshnessAnchor: Send + Sync {
    fn read(&self, store: StoreId) -> Result<Option<AnchorStamp>, VaultError>;

    fn write(
        &self,
        store: StoreId,
        generation: u64,
        digest: [u8; KEY_LEN],
    ) -> Result<(), VaultError>;
}

pub(crate) type AnchorHandle = Arc<dyn FreshnessAnchor>;

pub(crate) fn intent_store(store: StoreId) -> StoreId {
    let digest = sha256(&[b"astra anchor intent".as_slice(), &store.0].concat());
    let mut id = [0; ID_LEN];
    id.copy_from_slice(&digest[..ID_LEN]);
    StoreId(id)
}

use std::sync::Arc;

use astra_crypto::KEY_LEN;

use crate::{StoreId, VaultError};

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

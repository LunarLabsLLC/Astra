use std::collections::{BTreeMap, BTreeSet, HashMap};

use super::VaultStore;
use crate::model::duplicates::account_key;
use crate::model::{Entry, Folder, Match, Vault, classify};
use crate::{AnchorWarning, ItemId, VaultError, VaultId};

struct SnapshotVault {
    vault: Vault,
    folders: BTreeMap<ItemId, Folder>,
    entries: BTreeMap<ItemId, Entry>,
}

pub struct StoreSnapshot {
    personal: VaultId,
    vaults: BTreeMap<VaultId, SnapshotVault>,
    anchor_warning: Option<AnchorWarning>,
    recovery_key_displayed: bool,
    needs_device_enrolment: bool,
    master_password_needs_reentry: bool,
    has_pending_recovery_key: bool,
    rotation_pending: Result<bool, VaultError>,
    sync_ready: Result<(), VaultError>,
}

pub trait VaultRead {
    fn personal_vault(&self) -> VaultId;
    fn vaults(&self) -> Vec<(VaultId, &Vault)>;
    fn vault(&self, vault: VaultId) -> Option<&Vault>;
    fn folders(&self, vault: VaultId) -> Result<Vec<(ItemId, &Folder)>, VaultError>;
    fn entry(&self, vault: VaultId, item: ItemId) -> Result<&Entry, VaultError>;
    fn entry_folder(&self, vault: VaultId, item: ItemId) -> Result<Option<ItemId>, VaultError>;
    fn entries(&self, vault: VaultId) -> Result<Vec<(ItemId, &Entry)>, VaultError>;
    fn favourites(&self) -> Vec<(VaultId, ItemId)>;
    fn trash(&self) -> Vec<(VaultId, ItemId)>;
    fn search(&self, query: &str) -> Vec<(VaultId, ItemId)>;
    fn possible_seed_swaps(&self, vault: VaultId) -> Result<BTreeSet<ItemId>, VaultError>;
    fn anchor_warning(&self) -> Option<AnchorWarning>;
    fn recovery_key_displayed(&self) -> bool;
    fn needs_device_enrolment(&self) -> bool;
    fn master_password_needs_reentry(&self) -> bool;
    fn has_pending_recovery_key(&self) -> bool;
    fn rotation_pending(&self) -> Result<bool, VaultError>;
    fn sync_ready(&self) -> Result<(), VaultError>;
}

impl VaultStore {
    pub fn snapshot(&self) -> Result<StoreSnapshot, VaultError> {
        let mut vaults = BTreeMap::new();
        for (id, state) in &self.vaults {
            let folders = state
                .folders
                .iter()
                .map(|(item, sealed)| (*item, sealed.value.clone()))
                .collect();
            let mut entries = BTreeMap::new();
            for (item, sealed) in &state.entries {
                entries.insert(*item, sealed.value.duplicate()?);
            }
            vaults.insert(
                *id,
                SnapshotVault {
                    vault: state.vault.clone(),
                    folders,
                    entries,
                },
            );
        }
        Ok(StoreSnapshot {
            personal: self.personal_vault(),
            vaults,
            anchor_warning: self.anchor_warning(),
            recovery_key_displayed: self.recovery_key_displayed(),
            needs_device_enrolment: self.needs_device_enrolment(),
            master_password_needs_reentry: self.master_password_needs_reentry(),
            has_pending_recovery_key: self
                .pending_recovery_key()
                .is_ok_and(|pending| pending.is_some()),
            rotation_pending: self.rotation_pending(),
            sync_ready: self.sync_ready(),
        })
    }
}

impl VaultRead for VaultStore {
    fn personal_vault(&self) -> VaultId {
        VaultStore::personal_vault(self)
    }

    fn vaults(&self) -> Vec<(VaultId, &Vault)> {
        VaultStore::vaults(self)
    }

    fn vault(&self, vault: VaultId) -> Option<&Vault> {
        VaultStore::vault(self, vault)
    }

    fn folders(&self, vault: VaultId) -> Result<Vec<(ItemId, &Folder)>, VaultError> {
        VaultStore::folders(self, vault)
    }

    fn entry(&self, vault: VaultId, item: ItemId) -> Result<&Entry, VaultError> {
        VaultStore::entry(self, vault, item)
    }

    fn entry_folder(&self, vault: VaultId, item: ItemId) -> Result<Option<ItemId>, VaultError> {
        VaultStore::entry_folder(self, vault, item)
    }

    fn entries(&self, vault: VaultId) -> Result<Vec<(ItemId, &Entry)>, VaultError> {
        VaultStore::entries(self, vault)
    }

    fn favourites(&self) -> Vec<(VaultId, ItemId)> {
        VaultStore::favourites(self)
    }

    fn trash(&self) -> Vec<(VaultId, ItemId)> {
        VaultStore::trash(self)
    }

    fn search(&self, query: &str) -> Vec<(VaultId, ItemId)> {
        VaultStore::search(self, query)
    }

    fn possible_seed_swaps(&self, vault: VaultId) -> Result<BTreeSet<ItemId>, VaultError> {
        VaultStore::possible_seed_swaps(self, vault)
    }

    fn anchor_warning(&self) -> Option<AnchorWarning> {
        VaultStore::anchor_warning(self)
    }

    fn recovery_key_displayed(&self) -> bool {
        VaultStore::recovery_key_displayed(self)
    }

    fn needs_device_enrolment(&self) -> bool {
        VaultStore::needs_device_enrolment(self)
    }

    fn master_password_needs_reentry(&self) -> bool {
        VaultStore::master_password_needs_reentry(self)
    }

    fn has_pending_recovery_key(&self) -> bool {
        self.pending_recovery_key()
            .is_ok_and(|pending| pending.is_some())
    }

    fn rotation_pending(&self) -> Result<bool, VaultError> {
        VaultStore::rotation_pending(self)
    }

    fn sync_ready(&self) -> Result<(), VaultError> {
        VaultStore::sync_ready(self)
    }
}

impl VaultRead for StoreSnapshot {
    fn personal_vault(&self) -> VaultId {
        self.personal
    }

    fn vaults(&self) -> Vec<(VaultId, &Vault)> {
        let mut vaults: Vec<_> = self
            .vaults
            .iter()
            .map(|(id, state)| (*id, &state.vault))
            .collect();
        vaults.sort_by_key(|(id, vault)| (vault.order(), *id));
        vaults
    }

    fn vault(&self, vault: VaultId) -> Option<&Vault> {
        self.vaults.get(&vault).map(|state| &state.vault)
    }

    fn folders(&self, vault: VaultId) -> Result<Vec<(ItemId, &Folder)>, VaultError> {
        let state = self.vaults.get(&vault).ok_or(VaultError::NotFound)?;
        let mut folders: Vec<_> = state
            .folders
            .iter()
            .map(|(id, folder)| (*id, folder))
            .collect();
        folders.sort_by_key(|(id, folder)| (folder.order(), *id));
        Ok(folders)
    }

    fn entry(&self, vault: VaultId, item: ItemId) -> Result<&Entry, VaultError> {
        self.vaults
            .get(&vault)
            .ok_or(VaultError::NotFound)?
            .entries
            .get(&item)
            .ok_or(VaultError::NotFound)
    }

    fn entry_folder(&self, vault: VaultId, item: ItemId) -> Result<Option<ItemId>, VaultError> {
        let state = self.vaults.get(&vault).ok_or(VaultError::NotFound)?;
        Ok(self
            .entry(vault, item)?
            .folder()
            .filter(|folder| state.folders.contains_key(folder)))
    }

    fn entries(&self, vault: VaultId) -> Result<Vec<(ItemId, &Entry)>, VaultError> {
        let state = self.vaults.get(&vault).ok_or(VaultError::NotFound)?;
        let mut entries: Vec<_> = state
            .entries
            .iter()
            .filter(|(_, entry)| entry.trashed().is_none())
            .map(|(id, entry)| (*id, entry))
            .collect();
        entries.sort_by_key(|(id, entry)| (entry.order(), *id));
        Ok(entries)
    }

    fn favourites(&self) -> Vec<(VaultId, ItemId)> {
        let mut favourites: Vec<_> = self
            .vaults
            .iter()
            .flat_map(|(vault, state)| {
                state
                    .entries
                    .iter()
                    .map(move |(item, entry)| (*vault, *item, entry))
            })
            .filter(|(_, _, entry)| entry.trashed().is_none())
            .filter_map(|(vault, item, entry)| {
                entry.favourite().map(|position| (position, vault, item))
            })
            .collect();
        favourites.sort();
        favourites
            .into_iter()
            .map(|(_, vault, item)| (vault, item))
            .collect()
    }

    fn trash(&self) -> Vec<(VaultId, ItemId)> {
        let mut trashed: Vec<_> = self
            .vaults
            .iter()
            .flat_map(|(vault, state)| {
                state
                    .entries
                    .iter()
                    .map(move |(item, entry)| (*vault, *item, entry))
            })
            .filter_map(|(vault, item, entry)| {
                entry
                    .trashed()
                    .map(|when| (std::cmp::Reverse(when), vault, item))
            })
            .collect();
        trashed.sort();
        trashed
            .into_iter()
            .map(|(_, vault, item)| (vault, item))
            .collect()
    }

    fn search(&self, query: &str) -> Vec<(VaultId, ItemId)> {
        let query = query.trim().to_lowercase();
        let matches = |text: &str| text.to_lowercase().contains(&query);
        self.vaults()
            .into_iter()
            .flat_map(|(vault, _)| {
                self.entries(vault)
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|(_, entry)| {
                        entry.issuer().is_some_and(matches)
                            || matches(entry.account())
                            || entry.name().is_some_and(matches)
                            || entry.tags().iter().any(|tag| matches(tag))
                    })
                    .map(move |(item, _)| (vault, item))
            })
            .collect()
    }

    fn possible_seed_swaps(&self, vault: VaultId) -> Result<BTreeSet<ItemId>, VaultError> {
        let state = self.vaults.get(&vault).ok_or(VaultError::NotFound)?;
        let mut groups: HashMap<(String, String), Vec<(ItemId, &Entry)>> = HashMap::new();
        for (id, entry) in &state.entries {
            if entry.trashed().is_some() {
                continue;
            }
            groups
                .entry(account_key(entry.otp()))
                .or_default()
                .push((*id, entry));
        }
        let mut flagged = BTreeSet::new();
        for members in groups.values() {
            for (index, (first, first_entry)) in members.iter().enumerate() {
                for (second, second_entry) in &members[index + 1..] {
                    if classify(first_entry.otp(), second_entry.otp()) == Match::PossibleSeedSwap {
                        flagged.insert(*first);
                        flagged.insert(*second);
                    }
                }
            }
        }
        Ok(flagged)
    }

    fn anchor_warning(&self) -> Option<AnchorWarning> {
        self.anchor_warning
    }

    fn recovery_key_displayed(&self) -> bool {
        self.recovery_key_displayed
    }

    fn needs_device_enrolment(&self) -> bool {
        self.needs_device_enrolment
    }

    fn master_password_needs_reentry(&self) -> bool {
        self.master_password_needs_reentry
    }

    fn has_pending_recovery_key(&self) -> bool {
        self.has_pending_recovery_key
    }

    fn rotation_pending(&self) -> Result<bool, VaultError> {
        self.rotation_pending
    }

    fn sync_ready(&self) -> Result<(), VaultError> {
        self.sync_ready
    }
}

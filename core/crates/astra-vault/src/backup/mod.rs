use astra_crypto::{
    Argon2Profile, ENCAPPED_KEY_LEN, NONCE_LEN, Nonce, Purpose, RecoveryKey, SealedKey,
    SealingPublicKey, Suite, SymmetricKey, TAG_LEN, WRAPPED_KEY_LEN, seal_key,
};
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};
use zeroize::Zeroizing;

use crate::cbor::{SecretBytes, decode_canonical, encode, encode_secret};
use crate::store::{Change, unix_now};
use crate::{
    Entry, FORMAT_VERSION, Folder, ID_LEN, ItemId, Match, PasswordSlot, PasswordTarget,
    RestoreReport, Vault, VaultError, VaultId, VaultKind, VaultStore, classify,
};

pub const BACKUP_LABEL: &str = "astra/v1/backup";
pub const BACKUP_SEAL_INFO: &[u8] = b"astra/v1/backup-recovery-seal";
pub const MAX_BACKUP_LEN: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupProtection<'a> {
    RecoveryKey,
    Password(&'a [u8]),
    RecoveryKeyAndPassword(&'a [u8]),
}

pub enum BackupUnlock<'a> {
    RecoveryKey(&'a RecoveryKey),
    Password(&'a [u8]),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupFile {
    created: u64,
    recovery: Option<SealedKey>,
    password: Option<PasswordSlot>,
    nonce: Nonce,
    ciphertext: Vec<u8>,
}

pub struct BackupContents {
    personal: VaultId,
    vaults: Vec<BackupVault>,
}

pub struct BackupVault {
    id: VaultId,
    vault: Vault,
    folders: Vec<(ItemId, Folder)>,
    entries: Vec<(ItemId, Entry)>,
}

impl BackupFile {
    pub(crate) fn seal(
        plaintext: &[u8],
        recovery: Option<&SealingPublicKey>,
        password: Option<&[u8]>,
        created: u64,
    ) -> Result<Self, VaultError> {
        if recovery.is_none() && password.is_none() {
            return Err(VaultError::NoRecoveryKey);
        }
        let backup_key = SymmetricKey::generate()?;
        let aad = header_aad(created);
        let recovery = recovery
            .map(|public| seal_key(public, BACKUP_SEAL_INFO, &aad, &backup_key))
            .transpose()?;
        let password = password
            .map(|password| {
                PasswordSlot::seal(
                    password,
                    Argon2Profile::Standard,
                    PasswordTarget::BackupKey,
                    &backup_key,
                )
            })
            .transpose()?;
        let nonce = Nonce::generate()?;
        let ciphertext =
            astra_crypto::encrypt(&backup_key.derive(Purpose::Backup), &nonce, &aad, plaintext)?;
        Ok(Self {
            created,
            recovery,
            password,
            nonce,
            ciphertext,
        })
    }

    pub fn created(&self) -> u64 {
        self.created
    }

    pub fn has_recovery_slot(&self) -> bool {
        self.recovery.is_some()
    }

    pub fn has_password_slot(&self) -> bool {
        self.password.is_some()
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        encode(&WireBackup {
            v: FORMAT_VERSION,
            ct: ByteBuf::from(self.ciphertext.clone()),
            nonce: ByteArray::new(*self.nonce.as_bytes()),
            suite: Suite::One.id(),
            created: self.created,
            password: self.password.map(|slot| ByteBuf::from(slot.to_cbor())),
            recovery: self.recovery.map(|sealed| WireRecoverySlot {
                ct: ByteArray::new(sealed.ciphertext),
                enc: ByteArray::new(sealed.encapped),
            }),
        })
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, VaultError> {
        let wire: WireBackup = decode_canonical(bytes, MAX_BACKUP_LEN)?;
        if wire.v != FORMAT_VERSION {
            return Err(VaultError::UnsupportedVersion);
        }
        Suite::from_id(wire.suite).ok_or(VaultError::UnsupportedSuite)?;
        if wire.ct.len() < TAG_LEN || (wire.password.is_none() && wire.recovery.is_none()) {
            return Err(VaultError::Malformed);
        }
        Ok(Self {
            created: wire.created,
            recovery: wire.recovery.map(|slot| SealedKey {
                encapped: slot.enc.into_array(),
                ciphertext: slot.ct.into_array(),
            }),
            password: wire
                .password
                .map(|slot| PasswordSlot::from_cbor(&slot))
                .transpose()?,
            nonce: Nonce::from_bytes(wire.nonce.into_array()),
            ciphertext: wire.ct.into_vec(),
        })
    }

    pub fn open(&self, unlock: BackupUnlock<'_>) -> Result<BackupContents, VaultError> {
        let aad = header_aad(self.created);
        let backup_key = match unlock {
            BackupUnlock::RecoveryKey(recovery_key) => recovery_key.sealing_key()?.open_key(
                BACKUP_SEAL_INFO,
                &aad,
                self.recovery.as_ref().ok_or(VaultError::NotFound)?,
            )?,
            BackupUnlock::Password(password) => self
                .password
                .as_ref()
                .ok_or(VaultError::NotFound)?
                .open(password, PasswordTarget::BackupKey)?,
        };
        let plaintext = astra_crypto::decrypt(
            &backup_key.derive(Purpose::Backup),
            &self.nonce,
            &aad,
            &self.ciphertext,
        )?;
        BackupContents::from_cbor(plaintext.as_bytes())
    }
}

impl BackupContents {
    pub fn vaults(&self) -> &[BackupVault] {
        &self.vaults
    }

    fn to_cbor(&self) -> Zeroizing<Vec<u8>> {
        let mut capacity = 64;
        let item = |id: &ItemId, record: Zeroizing<Vec<u8>>, capacity: &mut usize| {
            *capacity += record.len() + ID_LEN + 16;
            WireItem {
                id: ByteArray::new(id.0),
                record: SecretBytes(record),
            }
        };
        let vaults = self
            .vaults
            .iter()
            .map(|vault| {
                let meta = vault.vault.meta_to_cbor();
                capacity += meta.len() + ID_LEN + 32;
                WireVault {
                    id: ByteArray::new(vault.id.0),
                    meta: SecretBytes(meta),
                    entries: vault
                        .entries
                        .iter()
                        .map(|(id, entry)| item(id, entry.to_cbor(), &mut capacity))
                        .collect(),
                    folders: vault
                        .folders
                        .iter()
                        .map(|(id, folder)| {
                            item(id, Zeroizing::new(folder.to_cbor()), &mut capacity)
                        })
                        .collect(),
                }
            })
            .collect();
        encode_secret(
            &WireContents {
                vaults,
                personal: ByteArray::new(self.personal.0),
            },
            capacity,
        )
    }

    fn from_cbor(bytes: &[u8]) -> Result<Self, VaultError> {
        let wire: WireContents = decode_canonical(bytes, MAX_BACKUP_LEN)?;
        let vaults = wire
            .vaults
            .into_iter()
            .map(|vault| {
                Ok(BackupVault {
                    id: VaultId(vault.id.into_array()),
                    vault: Vault::from_meta_cbor(VaultKind::Personal, &vault.meta.0)?,
                    folders: vault
                        .folders
                        .into_iter()
                        .map(|item| {
                            Ok((
                                ItemId(item.id.into_array()),
                                Folder::from_cbor(&item.record.0)?,
                            ))
                        })
                        .collect::<Result<_, VaultError>>()?,
                    entries: vault
                        .entries
                        .into_iter()
                        .map(|item| {
                            Ok((
                                ItemId(item.id.into_array()),
                                Entry::from_cbor(&item.record.0)?,
                            ))
                        })
                        .collect::<Result<_, VaultError>>()?,
                })
            })
            .collect::<Result<_, VaultError>>()?;
        Ok(Self {
            personal: VaultId(wire.personal.into_array()),
            vaults,
        })
    }
}

impl BackupVault {
    pub fn id(&self) -> VaultId {
        self.id
    }

    pub fn vault(&self) -> &Vault {
        &self.vault
    }

    pub fn folders(&self) -> &[(ItemId, Folder)] {
        &self.folders
    }

    pub fn entries(&self) -> &[(ItemId, Entry)] {
        &self.entries
    }
}

impl VaultStore {
    pub fn create_backup(&self, protection: BackupProtection<'_>) -> Result<Vec<u8>, VaultError> {
        let recovery = match protection {
            BackupProtection::Password(_) => None,
            BackupProtection::RecoveryKey | BackupProtection::RecoveryKeyAndPassword(_) => {
                Some(self.recovery_public().ok_or(VaultError::NoRecoveryKey)?)
            }
        };
        let password = match protection {
            BackupProtection::RecoveryKey => None,
            BackupProtection::Password(password)
            | BackupProtection::RecoveryKeyAndPassword(password) => Some(password),
        };
        let contents = self.backup_contents()?;
        Ok(
            BackupFile::seal(&contents.to_cbor(), recovery.as_ref(), password, unix_now())?
                .to_bytes(),
        )
    }

    fn backup_contents(&self) -> Result<BackupContents, VaultError> {
        let vaults = self
            .vaults()
            .into_iter()
            .filter(|(_, vault)| vault.kind() == VaultKind::Personal)
            .map(|(id, vault)| {
                let state = self.state(id)?;
                Ok(BackupVault {
                    id,
                    vault: vault.clone(),
                    folders: state
                        .folders
                        .iter()
                        .map(|(item, sealed)| (*item, sealed.value.clone()))
                        .collect(),
                    entries: state
                        .entries
                        .iter()
                        .filter(|(_, sealed)| sealed.value.trashed().is_none())
                        .map(|(item, sealed)| Ok((*item, sealed.value.duplicate()?)))
                        .collect::<Result<_, VaultError>>()?,
                })
            })
            .collect::<Result<_, VaultError>>()?;
        Ok(BackupContents {
            personal: self.personal_vault(),
            vaults,
        })
    }

    pub fn restore_backup(
        &mut self,
        contents: &BackupContents,
    ) -> Result<RestoreReport, VaultError> {
        let mut report = RestoreReport::default();
        let mut changes = Vec::new();
        let mut next_vault_order = self
            .vaults()
            .last()
            .map_or(0, |(_, vault)| vault.order() + 1);
        for backup in &contents.vaults {
            let target = if backup.id == contents.personal {
                self.personal_vault()
            } else {
                backup.id
            };
            let existing = self.vaults.get(&target);
            if existing.is_some_and(|state| state.vault.kind() != VaultKind::Personal) {
                continue;
            }
            if existing.is_none() {
                let mut vault = backup.vault.clone();
                vault.set_order(next_vault_order);
                next_vault_order += 1;
                changes.push(Change::Vault(target, vault));
                report.vaults_created += 1;
            }
            for (id, folder) in &backup.folders {
                if !existing.is_some_and(|state| state.folders.contains_key(id)) {
                    changes.push(Change::Folder(target, *id, folder.clone()));
                    report.folders_created += 1;
                }
            }
            let mut present: Vec<(ItemId, &Entry)> = existing
                .map(|state| {
                    state
                        .entries
                        .iter()
                        .map(|(id, sealed)| (*id, &sealed.value))
                        .collect()
                })
                .unwrap_or_default();
            for (id, entry) in &backup.entries {
                let verdict = present
                    .iter()
                    .map(|(other, existing)| {
                        if other == id {
                            Match::Duplicate
                        } else {
                            classify(existing.otp(), entry.otp())
                        }
                    })
                    .max_by_key(|verdict| match verdict {
                        Match::Distinct => 0,
                        Match::PossibleSeedSwap => 1,
                        Match::Duplicate => 2,
                    })
                    .unwrap_or(Match::Distinct);
                match verdict {
                    Match::Duplicate => report.duplicates += 1,
                    Match::PossibleSeedSwap => report.seed_swaps += 1,
                    Match::Distinct => {
                        changes.push(Change::Entry(target, *id, Box::new(entry.duplicate()?)));
                        present.push((*id, entry));
                        report.added += 1;
                    }
                }
            }
        }
        self.apply(changes)?;
        Ok(report)
    }
}

fn header_aad(created: u64) -> Vec<u8> {
    encode(&(BACKUP_LABEL, FORMAT_VERSION, Suite::One.id(), created))
}

#[derive(Serialize, Deserialize)]
struct WireBackup {
    v: u64,
    ct: ByteBuf,
    nonce: ByteArray<NONCE_LEN>,
    suite: u64,
    created: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    password: Option<ByteBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    recovery: Option<WireRecoverySlot>,
}

#[derive(Serialize, Deserialize)]
struct WireRecoverySlot {
    ct: ByteArray<WRAPPED_KEY_LEN>,
    enc: ByteArray<ENCAPPED_KEY_LEN>,
}

#[derive(Serialize, Deserialize)]
struct WireContents {
    vaults: Vec<WireVault>,
    personal: ByteArray<ID_LEN>,
}

#[derive(Serialize, Deserialize)]
struct WireVault {
    id: ByteArray<ID_LEN>,
    meta: SecretBytes,
    entries: Vec<WireItem>,
    folders: Vec<WireItem>,
}

#[derive(Serialize, Deserialize)]
struct WireItem {
    id: ByteArray<ID_LEN>,
    record: SecretBytes,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::error_name;
    use crate::{Protection, VaultStore};

    #[derive(serde::Deserialize)]
    struct Vectors {
        recovery_key: String,
        password_hex: String,
        personal_vault_id_hex: String,
        contents_hex: String,
        entry_item_id_hex: String,
        entry_record_hex: String,
        folder_record_hex: String,
        backup_hex: String,
        recovery_only_backup_hex: String,
        decode_failures: Vec<Failure>,
        open_failures: Vec<OpenFailure>,
    }

    #[derive(serde::Deserialize)]
    struct Failure {
        name: String,
        backup_hex: String,
        error: String,
    }

    #[derive(serde::Deserialize)]
    struct OpenFailure {
        name: String,
        backup_hex: String,
    }

    fn vectors() -> Vectors {
        serde_json::from_str(include_str!(
            "../../../../../spec/vectors/vault/backup.json"
        ))
        .unwrap()
    }

    fn file(text: &str) -> BackupFile {
        BackupFile::from_bytes(&hex::decode(text).unwrap()).unwrap()
    }

    fn check_contents(vectors: &Vectors, contents: &BackupContents) {
        assert_eq!(
            hex::encode(contents.to_cbor().as_slice()),
            vectors.contents_hex
        );
        assert_eq!(
            hex::encode(contents.personal.0),
            vectors.personal_vault_id_hex
        );
        let names: Vec<_> = contents
            .vaults()
            .iter()
            .map(|vault| vault.vault().name())
            .collect();
        assert_eq!(names, ["Personal", "Calder Works"]);
        let personal = &contents.vaults()[0];
        assert_eq!(
            hex::encode(personal.entries()[0].0.0),
            vectors.entry_item_id_hex
        );
        assert_eq!(
            hex::encode(personal.entries()[0].1.to_cbor().as_slice()),
            vectors.entry_record_hex
        );
        assert_eq!(
            hex::encode(personal.folders()[0].1.to_cbor()),
            vectors.folder_record_hex
        );
    }

    #[test]
    fn the_shared_backup_opens_with_the_recovery_key_and_the_password() {
        let vectors = vectors();
        let backup = file(&vectors.backup_hex);
        assert_eq!(hex::encode(backup.to_bytes()), vectors.backup_hex);
        assert!(backup.has_recovery_slot() && backup.has_password_slot());
        let recovery_key = RecoveryKey::parse(&vectors.recovery_key).unwrap();
        check_contents(
            &vectors,
            &backup
                .open(BackupUnlock::RecoveryKey(&recovery_key))
                .unwrap(),
        );
        let password = hex::decode(&vectors.password_hex).unwrap();
        check_contents(
            &vectors,
            &backup.open(BackupUnlock::Password(&password)).unwrap(),
        );
        assert!(
            backup
                .open(BackupUnlock::Password(b"wrong password"))
                .is_err()
        );
        assert!(
            backup
                .open(BackupUnlock::RecoveryKey(&RecoveryKey::generate().unwrap()))
                .is_err()
        );
        let recovery_only = file(&vectors.recovery_only_backup_hex);
        assert!(!recovery_only.has_password_slot());
        assert_eq!(
            recovery_only.open(BackupUnlock::Password(&password)).err(),
            Some(VaultError::NotFound)
        );
        check_contents(
            &vectors,
            &recovery_only
                .open(BackupUnlock::RecoveryKey(&recovery_key))
                .unwrap(),
        );
    }

    #[test]
    fn malformed_and_tampered_backups_are_rejected() {
        let vectors = vectors();
        for case in &vectors.decode_failures {
            let error = BackupFile::from_bytes(&hex::decode(&case.backup_hex).unwrap())
                .err()
                .unwrap_or_else(|| panic!("accepted {}", case.name));
            assert_eq!(error_name(error), case.error, "{}", case.name);
        }
        let recovery_key = RecoveryKey::parse(&vectors.recovery_key).unwrap();
        for case in &vectors.open_failures {
            assert!(
                file(&case.backup_hex)
                    .open(BackupUnlock::RecoveryKey(&recovery_key))
                    .is_err(),
                "{}",
                case.name
            );
        }
    }

    #[test]
    fn organisation_vaults_are_never_backed_up_or_restored_into() {
        let directory = std::env::temp_dir().join(format!(
            "astra-org-{}",
            hex::encode(astra_crypto::random_bytes::<8>().unwrap())
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("vault.sqlite");
        let mut store = VaultStore::create(
            &path,
            Protection::Password(b"test password", Argon2Profile::Constrained),
        )
        .unwrap();
        let organisation = VaultId([9; ID_LEN]);
        store
            .insert_organisation_vault(organisation, "Scala Studios")
            .unwrap();
        let backup = BackupFile::from_bytes(
            &store
                .create_backup(BackupProtection::Password(b"backup password"))
                .unwrap(),
        )
        .unwrap();
        let contents = backup
            .open(BackupUnlock::Password(b"backup password"))
            .unwrap();
        assert!(
            contents
                .vaults()
                .iter()
                .all(|vault| vault.id() != organisation)
        );
        assert_eq!(contents.vaults().len(), 1);
        let crafted = BackupContents {
            personal: VaultId([1; ID_LEN]),
            vaults: vec![BackupVault {
                id: organisation,
                vault: Vault::new(VaultKind::Personal, "Injected".to_owned(), 0).unwrap(),
                folders: vec![(
                    ItemId([4; ID_LEN]),
                    Folder::new("Injected".to_owned(), None, 0).unwrap(),
                )],
                entries: Vec::new(),
            }],
        };
        let report = store.restore_backup(&crafted).unwrap();
        assert_eq!(report, RestoreReport::default());
        assert!(store.folders(organisation).unwrap().is_empty());
        assert_eq!(
            store.vault(organisation).unwrap().kind(),
            VaultKind::Organisation
        );
        std::fs::remove_dir_all(&directory).unwrap();
    }
}

#[cfg(test)]
mod restore_tests {
    use super::*;
    use crate::{EntryEdit, Protection};
    use astra_otp::{Algorithm, Digits, OtpKind, OtpUri, Period, Secret};

    fn otp(issuer: &str, account: &str, secret: &[u8], hotp: bool) -> OtpUri {
        let kind = if hotp {
            OtpKind::Hotp { counter: 42 }
        } else {
            OtpKind::Totp {
                period: Period::DEFAULT,
            }
        };
        OtpUri::new(
            kind,
            Secret::from_bytes(secret.to_vec()).unwrap(),
            Algorithm::Sha512,
            Digits::new(8).unwrap(),
            Some(issuer.to_owned()),
            account.to_owned(),
        )
        .unwrap()
    }

    type Snapshot = Vec<(
        Option<VaultId>,
        String,
        u64,
        Vec<(ItemId, Vec<u8>)>,
        Vec<(ItemId, Vec<u8>)>,
    )>;

    fn snapshot(store: &VaultStore, personal: VaultId) -> Snapshot {
        store
            .vaults()
            .into_iter()
            .map(|(id, vault)| {
                let state = store.state(id).unwrap();
                (
                    (id != personal).then_some(id),
                    vault.name().to_owned(),
                    vault.order(),
                    state
                        .entries
                        .iter()
                        .filter(|(_, sealed)| sealed.value.trashed().is_none())
                        .map(|(item, sealed)| (*item, sealed.value.to_cbor().to_vec()))
                        .collect(),
                    state
                        .folders
                        .iter()
                        .map(|(item, sealed)| (*item, sealed.value.to_cbor()))
                        .collect(),
                )
            })
            .collect()
    }

    #[test]
    fn a_backup_restores_identical_entries_into_a_clean_store() {
        let directory = std::env::temp_dir().join(format!(
            "astra-restore-{}",
            hex::encode(astra_crypto::random_bytes::<8>().unwrap())
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let protection = Protection::Password(b"source password", Argon2Profile::Constrained);
        let mut source = VaultStore::create(&directory.join("source.sqlite"), protection).unwrap();
        let personal = source.personal_vault();
        let client = source.create_vault("Calder Works").unwrap();
        let folder = source.create_folder(personal, "Work", None).unwrap();
        let child = source
            .create_folder(personal, "Clients", Some(folder))
            .unwrap();
        let mut items = Vec::new();
        for (index, (vault, issuer)) in [
            (personal, "GitHub"),
            (personal, "GitLab"),
            (client, "Fastmail"),
            (client, "Linear"),
        ]
        .into_iter()
        .enumerate()
        {
            let crate::AddOutcome::Added(item) = source
                .add_entry(
                    vault,
                    otp(
                        issuer,
                        "luna",
                        format!("seed number {index}").as_bytes(),
                        index % 2 == 1,
                    ),
                    false,
                )
                .unwrap()
            else {
                panic!("not added");
            };
            items.push((vault, item));
        }
        source
            .edit_entry(personal, items[0].1, EntryEdit::Folder(Some(child)))
            .unwrap();
        source
            .edit_entry(
                personal,
                items[1].1,
                EntryEdit::Name(Some("Work GitLab".to_owned())),
            )
            .unwrap();
        source
            .edit_entry(
                client,
                items[2].1,
                EntryEdit::Tags(vec!["billing".to_owned()]),
            )
            .unwrap();
        source.set_favourite(client, items[3].1, true).unwrap();
        source.reorder_entry(personal, items[1].1, 0).unwrap();
        let recovery_key = source.create_recovery_key().unwrap();
        let bytes = source.create_backup(BackupProtection::RecoveryKey).unwrap();
        let expected = snapshot(&source, personal);

        let mut target = VaultStore::create(
            &directory.join("target.sqlite"),
            Protection::Password(b"target password", Argon2Profile::Constrained),
        )
        .unwrap();
        let target_personal = target.personal_vault();
        let contents = BackupFile::from_bytes(&bytes)
            .unwrap()
            .open(BackupUnlock::RecoveryKey(&recovery_key))
            .unwrap();
        target.restore_backup(&contents).unwrap();
        let restored = snapshot(&target, target_personal);
        assert!(restored == expected);
        drop(target);
        let reopened = VaultStore::unlock(
            &directory.join("target.sqlite"),
            crate::Unlock::Password(b"target password"),
        )
        .unwrap();
        assert!(snapshot(&reopened, target_personal) == expected);
        assert_eq!(reopened.favourites(), [(client, items[3].1)]);
        std::fs::remove_dir_all(&directory).unwrap();
    }
}

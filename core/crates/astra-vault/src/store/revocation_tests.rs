use astra_crypto::SigningKey;

use super::tests::fixture;
use super::*;
use crate::{BackupFile, BackupProtection, BackupUnlock, Receipt};

const PASSWORD: &[u8] = b"correct horse battery";

fn password() -> Protection<'static> {
    Protection::Password(PASSWORD, Argon2Profile::Constrained)
}

fn rotation() -> Rotation<'static> {
    Rotation {
        recovery: RotationRecovery::None,
        device_key: None,
        password: Some(RotationPassword::Current(PASSWORD)),
    }
}

struct Pair {
    first: VaultStore,
    second: VaultStore,
    vault: VaultId,
    base: usize,
}

fn pair(path: &std::path::Path) -> Pair {
    let mut first = VaultStore::create(path, password()).unwrap();
    let vault = first.personal_vault();
    for name in ["First", "Second", "Third"] {
        let otp = OtpUri::parse(&format!("otpauth://totp/{name}?secret=JBSWY3DPEHPK3PXP")).unwrap();
        first.add_entry(vault, otp, false).unwrap();
    }
    let (peer, peer_key) = super::tests::paired_device(&mut first);
    let copy = path.with_file_name("second.sqlite");
    std::fs::copy(path, &copy).unwrap();
    let mut second = VaultStore::unlock(&copy, Unlock::Password(PASSWORD)).unwrap();
    second.device = peer;
    second.signer = peer_key;
    let base = db::registry(&first.connection).unwrap().len();
    Pair {
        first,
        second,
        vault,
        base,
    }
}

fn appended(store: &VaultStore, base: usize) -> Vec<Vec<u8>> {
    db::registry(&store.connection).unwrap().split_off(base)
}

fn head(store: &VaultStore, vault: VaultId) -> Vec<u8> {
    db::commits(&store.connection, vault)
        .unwrap()
        .pop()
        .unwrap()
}

#[test]
fn a_receiver_takes_a_rotation_and_refuses_stale_or_tampered_vault_data() {
    let fixture = fixture();
    let Pair {
        mut first,
        second,
        vault,
        base,
    } = pair(&fixture.path);
    first.rotate_keys(rotation()).unwrap();
    let entries = appended(&first, base);
    let rekey = head(&first, vault);
    let (_, records) = first.sync_state().unwrap().vault_snapshot(vault).unwrap();

    let mut state = second.sync_state().unwrap();
    state.receive_registry(&entries).unwrap();
    assert_eq!(state.epoch(), first.epoch());

    let mut tampered = records.clone();
    let SyncRecordState::Live { wrapped_key, .. } = &mut tampered[0].state else {
        panic!("expected a live record");
    };
    wrapped_key.push(0);
    assert_eq!(
        state
            .clone()
            .receive_vault(vault, std::slice::from_ref(&rekey), tampered),
        Err(VaultError::Tampered)
    );
    assert_eq!(
        state
            .clone()
            .receive_vault(vault, std::slice::from_ref(&rekey), records[1..].to_vec()),
        Err(VaultError::Tampered)
    );
    state
        .receive_vault(vault, std::slice::from_ref(&rekey), records)
        .unwrap();
    assert!(state.is_rekey_head(vault));

    let rekeyed = Commit::from_cbor(&rekey).unwrap();
    let opened = &first.vaults[&vault];
    let mut header =
        CommitHeader::after(Some(&rekeyed), vault, VaultKind::Personal, first.device).unwrap();
    header.epoch = second.epoch();
    header.registry = first.registry.head();
    let stale = Commit::seal(&first.signer, header, &opened.key, &opened.vault).unwrap();
    assert_eq!(
        state.receive_vault(vault, &[stale.to_cbor()], Vec::new()),
        Err(VaultError::InvalidField)
    );
}

#[test]
fn a_receiver_learns_that_it_was_revoked_and_refuses_unsupported_entries() {
    let fixture = fixture();
    let Pair {
        mut first,
        second,
        base,
        ..
    } = pair(&fixture.path);
    let revoked = second.device;
    first
        .revoke_device(revoked, Unlock::Password(PASSWORD), rotation())
        .unwrap();
    let entries = appended(&first, base);
    let mut state = second.sync_state().unwrap();
    assert_eq!(
        state.clone().receive_registry(&entries),
        Err(VaultError::DeviceRevoked)
    );

    let signing = SigningKey::generate().unwrap();
    let foreign = second
        .registry
        .clone()
        .append(
            EntryKind::Server {
                url: "https://other.example.test".into(),
                receipt_key: signing.verifying_key(),
            },
            Signer::Device(second.device),
            &[&second.signer],
        )
        .unwrap();
    assert_eq!(
        state.receive_registry(&[foreign]),
        Err(VaultError::UnsupportedVersion)
    );
    assert_eq!(state.registry_head(), second.registry.head());
}

fn receipt(store: &VaultStore, key: &SigningKey, head: (u64, Hash)) -> Vec<u8> {
    let state = store.sync_checkpoint().unwrap();
    Receipt::sign(
        key,
        "https://example.test",
        state.account(),
        state.device(),
        [0; crate::JTI_LEN],
        unix_now_ms().unwrap(),
        head,
        Vec::new(),
    )
    .unwrap()
    .to_cbor()
}

pub(super) fn registered(store: &mut VaultStore) -> SigningKey {
    let receipt_key = SigningKey::generate().unwrap();
    store
        .pin_server("https://example.test", receipt_key.verifying_key())
        .unwrap();
    let mut state = store.sync_checkpoint().unwrap();
    let registered = receipt(store, &receipt_key, state.registry_head());
    store
        .persist_sync(&mut state, &registered, SyncScope::Registration)
        .unwrap();
    assert!(store.is_synced());
    receipt_key
}

#[test]
fn a_synced_store_replaces_its_recovery_key_only_through_the_server() {
    let fixture = fixture();
    let Pair { mut first, .. } = pair(&fixture.path);
    let receipt_key = registered(&mut first);
    let before = db::registry(&first.connection).unwrap();
    let replacement = RecoveryKey::generate().unwrap();
    let replace = || Rotation {
        recovery: RotationRecovery::Replace(&replacement),
        device_key: None,
        password: Some(RotationPassword::Current(PASSWORD)),
    };
    assert_eq!(first.rotate_keys(replace()), Err(VaultError::SyncRequired));
    assert_eq!(db::registry(&first.connection).unwrap(), before);
    assert!(!first.rotation_pending().unwrap());

    let outgoing = first.rotate_keys_synced(replace()).unwrap();
    assert_eq!(outgoing.revoking, None);
    assert_eq!(db::registry(&first.connection).unwrap(), before);
    let kinds: Vec<&str> = outgoing
        .entries
        .iter()
        .map(|entry| RegistryEntry::from_cbor(entry).unwrap().kind.name())
        .collect();
    assert_eq!(
        kinds,
        ["set-recovery", "add-device", "replace-device", "epoch"]
    );
    assert_eq!(first.sync_state().err(), Some(VaultError::RotationRequired));

    let receipt = receipt(&first, &receipt_key, outgoing.head);
    first
        .install_outgoing(None, Some(RotationPassword::Current(PASSWORD)), &receipt)
        .unwrap();
    let mut expected = before;
    expected.extend(outgoing.entries.iter().cloned());
    assert_eq!(db::registry(&first.connection).unwrap(), expected);
    assert_eq!(first.registry.head(), outgoing.head);
    let recovery_blob = first
        .rotation_deliveries()
        .unwrap()
        .into_iter()
        .find(|delivery| delivery.device.is_none())
        .unwrap()
        .blob;
    assert_eq!(
        first.registry.recovery().map(|info| info.blob),
        Some(sha256(&recovery_blob))
    );
    first.clear_rotation_deliveries().unwrap();
    drop(first);
    VaultStore::unlock(&fixture.path, Unlock::RecoveryKey(&replacement)).unwrap();
}

#[test]
fn a_synced_leaked_password_rotation_installs_only_with_a_new_password() {
    let fixture = fixture();
    let Pair { mut first, .. } = pair(&fixture.path);
    let receipt_key = registered(&mut first);
    let replacement: &[u8] = b"a completely different passphrase";
    let outgoing = first
        .rotate_keys_synced(Rotation {
            recovery: RotationRecovery::None,
            device_key: None,
            password: Some(RotationPassword::New(replacement, Argon2Profile::Standard)),
        })
        .unwrap();
    let receipt = receipt(&first, &receipt_key, outgoing.head);
    drop(first);
    let mut first = VaultStore::unlock(&fixture.path, Unlock::Password(PASSWORD)).unwrap();
    assert_eq!(
        first.rotation_password_profile().unwrap(),
        Some(Argon2Profile::Standard)
    );
    assert_eq!(
        first.install_outgoing(None, None, &receipt),
        Err(VaultError::PasswordChangeRequired)
    );
    assert_eq!(
        first.install_outgoing(None, Some(RotationPassword::Current(PASSWORD)), &receipt),
        Err(VaultError::PasswordChangeRequired)
    );
    assert_eq!(
        first.install_outgoing(
            None,
            Some(RotationPassword::New(
                replacement,
                Argon2Profile::Constrained
            )),
            &receipt,
        ),
        Err(VaultError::Downgrade)
    );
    assert_eq!(
        first.install_outgoing(
            None,
            Some(RotationPassword::New(PASSWORD, Argon2Profile::Standard)),
            &receipt,
        ),
        Err(VaultError::PasswordChangeRequired)
    );
    first
        .install_outgoing(
            None,
            Some(RotationPassword::New(replacement, Argon2Profile::Standard)),
            &receipt,
        )
        .unwrap();
    drop(first);
    assert!(VaultStore::unlock(&fixture.path, Unlock::Password(PASSWORD)).is_err());
    VaultStore::unlock(&fixture.path, Unlock::Password(replacement)).unwrap();
}

#[test]
fn an_unsent_synced_rotation_is_dropped_and_a_sent_one_waits_for_the_server() {
    let fixture = fixture();
    let Pair {
        mut first, second, ..
    } = pair(&fixture.path);
    let revoked = second.device;
    let receipt_key = registered(&mut first);
    assert_eq!(
        first
            .revoke_device_synced(first.device, Unlock::Password(PASSWORD), rotation())
            .err(),
        Some(VaultError::NotFound)
    );

    first
        .prepare_rotation(&RotationRecovery::None, Some(revoked), false, None)
        .unwrap();
    assert!(first.rotation_pending().unwrap());
    drop(first);
    let mut first = VaultStore::unlock(&fixture.path, Unlock::Password(PASSWORD)).unwrap();
    assert!(!first.rotation_pending().unwrap());
    assert!(first.active_devices().contains(&revoked));

    let (outgoing, _) = first
        .revoke_device_synced(revoked, Unlock::Password(PASSWORD), rotation())
        .unwrap();
    assert_eq!(outgoing.revoking, Some(revoked));
    assert_eq!(outgoing.base, first.registry.head());
    assert_eq!(first.sync_state().err(), Some(VaultError::RotationRequired));
    drop(first);
    let mut first = VaultStore::unlock(&fixture.path, Unlock::Password(PASSWORD)).unwrap();
    assert_eq!(first.outgoing_rotation().unwrap(), Some(outgoing.clone()));
    assert_eq!(
        first.resume_rotation(None, Some(RotationPassword::Current(PASSWORD))),
        Err(VaultError::RotationRequired)
    );
    assert!(first.active_devices().contains(&revoked));
    first.cancel_rotation().unwrap();
    assert_eq!(first.outgoing_rotation().unwrap(), None);
    assert!(!first.rotation_pending().unwrap());
    assert!(first.sync_state().is_ok());
    assert!(first.pending_recovery_key().unwrap().is_none());

    let (outgoing, replacement) = first
        .revoke_device_synced(revoked, Unlock::Password(PASSWORD), rotation())
        .unwrap();
    drop(first);
    let mut first = VaultStore::unlock(&fixture.path, Unlock::Password(PASSWORD)).unwrap();
    let receipt = receipt(&first, &receipt_key, outgoing.head);
    first
        .install_outgoing(None, Some(RotationPassword::Current(PASSWORD)), &receipt)
        .unwrap();
    assert!(!first.active_devices().contains(&revoked));
    assert!(first.sync_checkpoint().is_ok());
    drop(first);
    let mut first = VaultStore::unlock(&fixture.path, Unlock::Password(PASSWORD)).unwrap();
    assert!(first.pending_recovery_key().unwrap().unwrap().encode() == replacement.encode());
    first.confirm_recovery_key().unwrap();
    assert!(first.pending_recovery_key().unwrap().is_none());
}

#[test]
fn any_altered_rekey_record_is_refused() {
    use proptest::prelude::*;
    use proptest::test_runner::{Config, TestRunner};

    let fixture = fixture();
    let Pair {
        mut first,
        second,
        vault,
        base,
    } = pair(&fixture.path);
    let mut state = second.sync_state().unwrap();
    first.rotate_keys(rotation()).unwrap();
    state.receive_registry(&appended(&first, base)).unwrap();
    let rekey = head(&first, vault);
    let (_, records) = first.sync_state().unwrap().vault_snapshot(vault).unwrap();
    let mut runner = TestRunner::new(Config {
        cases: 64,
        ..Config::default()
    });
    runner
        .run(
            &(0..records.len(), any::<usize>(), any::<bool>(), 1u8..),
            |(index, offset, envelope, flip)| {
                let mut altered = records.clone();
                let SyncRecordState::Live {
                    envelope: sealed,
                    wrapped_key,
                } = &mut altered[index].state
                else {
                    return Err(TestCaseError::fail("expected live records"));
                };
                let bytes = if envelope { sealed } else { wrapped_key };
                let at = offset % bytes.len();
                bytes[at] ^= flip;
                prop_assert_eq!(
                    state
                        .clone()
                        .receive_vault(vault, std::slice::from_ref(&rekey), altered),
                    Err(VaultError::Tampered)
                );
                Ok(())
            },
        )
        .unwrap();
    state
        .receive_vault(vault, std::slice::from_ref(&rekey), records)
        .unwrap();
}

#[test]
fn a_revoked_device_cannot_forge_a_recovery_key_backup_with_the_old_backup_auth() {
    use crate::backup::{BackupFile, BackupProtection, BackupUnlock};

    let (victim_fixture, attacker_fixture) = (fixture(), fixture());
    let mut store = VaultStore::create(&victim_fixture.path, password()).unwrap();
    let original_key = store.create_recovery_key().unwrap();
    store.mark_recovery_key_displayed().unwrap();
    let (paired, _) = super::tests::paired_device(&mut store);
    let old_public = store.recovery_public().unwrap();
    let old_auth = store.backup_auth().unwrap();

    let replacement = store
        .revoke_device(
            paired,
            Unlock::Password(PASSWORD),
            Rotation {
                recovery: RotationRecovery::Entered(&original_key),
                device_key: None,
                password: Some(RotationPassword::Current(PASSWORD)),
            },
        )
        .unwrap();
    assert_eq!(store.epoch(), 1);
    assert!(!store.active_devices().contains(&paired));
    let new_public = store.recovery_public().unwrap();
    let new_auth = store.backup_auth().unwrap();
    assert_ne!(new_public, old_public);
    assert_ne!(new_auth.as_slice(), old_auth.as_slice());

    let mut attacker = VaultStore::create(&attacker_fixture.path, password()).unwrap();
    let planted = attacker.personal_vault();
    let otp = OtpUri::parse("otpauth://totp/Planted:luna?secret=JBSWY3DPEHPK3PXP").unwrap();
    attacker.add_entry(planted, otp, false).unwrap();
    let attacker_bytes = attacker
        .create_backup(BackupProtection::Password(PASSWORD), None)
        .unwrap();
    let plaintext = BackupFile::from_bytes(&attacker_bytes)
        .unwrap()
        .open(BackupUnlock::Password(PASSWORD))
        .unwrap()
        .to_cbor();

    let forged_with_old_keys =
        BackupFile::seal(&plaintext, Some(&old_public), None, 1, Some(&old_auth))
            .unwrap()
            .to_bytes();
    assert!(
        BackupFile::from_bytes(&forged_with_old_keys)
            .unwrap()
            .open(BackupUnlock::RecoveryKey(&replacement))
            .is_err()
    );

    let forged_with_old_auth =
        BackupFile::seal(&plaintext, Some(&new_public), None, 1, Some(&old_auth))
            .unwrap()
            .to_bytes();
    assert_eq!(
        BackupFile::from_bytes(&forged_with_old_auth)
            .unwrap()
            .open(BackupUnlock::RecoveryKey(&replacement))
            .err(),
        Some(VaultError::Tampered)
    );

    let genuine = store
        .create_backup(BackupProtection::RecoveryKey, None)
        .unwrap();
    assert!(
        BackupFile::from_bytes(&genuine)
            .unwrap()
            .open(BackupUnlock::RecoveryKey(&replacement))
            .is_ok()
    );
}

#[test]
fn an_incoming_epoch_does_not_wipe_a_pending_recovery_key() {
    let fixture = fixture();
    let mut first = VaultStore::create(&fixture.path, password()).unwrap();
    let original_key = first.create_recovery_key().unwrap();
    first.mark_recovery_key_displayed().unwrap();
    let vault = first.personal_vault();
    let otp = OtpUri::parse("otpauth://totp/PendingKey?secret=JBSWY3DPEHPK3PXP").unwrap();
    first.add_entry(vault, otp, false).unwrap();

    let add_peer = |store: &mut VaultStore| {
        let device = DeviceId(crate::envelope::random_id().unwrap());
        let signer = SigningKey::generate().unwrap();
        let encryption = SymmetricKey::generate().unwrap();
        let entry = store
            .registry
            .clone()
            .append(
                EntryKind::AddDevice {
                    device,
                    key: signer.verifying_key(),
                    encryption: public_of(&encryption),
                    via: Via::Pairing,
                },
                Signer::Device(store.device),
                &[&store.signer],
            )
            .unwrap();
        store.apply(vec![Change::Registry(entry)]).unwrap();
        (device, signer, encryption)
    };
    let (second_device, second_signer, second_encryption) = add_peer(&mut first);
    let (third_device, _, _) = add_peer(&mut first);

    let receipt_key = SigningKey::generate().unwrap();
    first
        .pin_server("https://example.test", receipt_key.verifying_key())
        .unwrap();

    let second_path = fixture.path.with_file_name("second.sqlite");
    std::fs::copy(&fixture.path, &second_path).unwrap();
    let mut second = VaultStore::unlock(&second_path, Unlock::Password(PASSWORD)).unwrap();
    second.device = second_device;
    second.signer = second_signer;
    second.encryption = second_encryption;

    let mut now = unix_now_ms().unwrap();
    let mut sign_receipt = |state: &SyncState, include_vault: bool| {
        now = now.max(unix_now_ms().unwrap()) + 1;
        let vaults = if include_vault {
            let (seq, hash, counter) = state.vault_head(vault).unwrap();
            vec![crate::ReceiptVault {
                vault,
                seq,
                hash,
                counter,
            }]
        } else {
            Vec::new()
        };
        Receipt::sign(
            &receipt_key,
            "https://example.test",
            state.account(),
            state.device(),
            [0; crate::JTI_LEN],
            now,
            state.registry_head(),
            vaults,
        )
        .unwrap()
        .to_cbor()
    };

    let mut first_reg = first.sync_checkpoint().unwrap();
    let first_reg_receipt = sign_receipt(&first_reg, false);
    first
        .persist_sync(&mut first_reg, &first_reg_receipt, SyncScope::Registration)
        .unwrap();
    let first_push_receipt = sign_receipt(&first_reg, true);
    first
        .persist_sync(&mut first_reg, &first_push_receipt, SyncScope::Push(vault))
        .unwrap();
    let mut second_reg = second.sync_checkpoint().unwrap();
    let second_reg_receipt = sign_receipt(&second_reg, false);
    second
        .persist_sync(
            &mut second_reg,
            &second_reg_receipt,
            SyncScope::Registration,
        )
        .unwrap();
    let second_push_receipt = sign_receipt(&second_reg, true);
    second
        .persist_sync(
            &mut second_reg,
            &second_push_receipt,
            SyncScope::Push(vault),
        )
        .unwrap();

    let base_before_a = db::registry(&first.connection).unwrap().len();
    let (a_outgoing, replacement) = first
        .revoke_device_synced(third_device, Unlock::Password(PASSWORD), rotation())
        .unwrap();
    let a_install_receipt = receipt(&first, &receipt_key, a_outgoing.head);
    first
        .install_outgoing(
            None,
            Some(RotationPassword::Current(PASSWORD)),
            &a_install_receipt,
        )
        .unwrap();
    let a_deliveries = first.rotation_deliveries().unwrap();
    let b_blob = a_deliveries
        .iter()
        .find(|delivery| delivery.device == Some(second_device))
        .unwrap()
        .blob
        .clone();
    let a_recovery_blob = a_deliveries
        .iter()
        .find(|delivery| delivery.device.is_none())
        .unwrap()
        .blob
        .clone();
    first.clear_rotation_deliveries().unwrap();
    let a_entries = appended(&first, base_before_a);
    let a_rekey = head(&first, vault);
    let (_, a_records) = first.sync_state().unwrap().vault_snapshot(vault).unwrap();
    let mut a_pushed = first.sync_checkpoint().unwrap();
    a_pushed
        .receive_vault(vault, std::slice::from_ref(&a_rekey), a_records.clone())
        .unwrap();
    let a_push_receipt = sign_receipt(&a_pushed, true);
    first
        .persist_sync(&mut a_pushed, &a_push_receipt, SyncScope::Push(vault))
        .unwrap();
    assert!(first.pending_recovery_key().unwrap().unwrap().encode() == replacement.encode());
    assert_ne!(replacement.encode(), original_key.encode());

    let mut b_pull = second.sync_checkpoint().unwrap();
    b_pull.receive_registry(&a_entries).unwrap();
    b_pull
        .receive_vault(vault, std::slice::from_ref(&a_rekey), a_records)
        .unwrap();
    let b_pull_receipt = sign_receipt(&b_pull, true);
    second
        .persist_sync_epoch(
            &mut b_pull,
            &b_pull_receipt,
            &EpochKeys {
                blob: &b_blob,
                recovery_blob: Some(&a_recovery_blob),
                device_key: None,
                password: Some(RotationPassword::Current(PASSWORD)),
            },
        )
        .unwrap();
    assert_eq!(second.epoch(), 1);

    let first_epoch1_device = first.device;
    let base_before_b = db::registry(&second.connection).unwrap().len();
    let b_outgoing = second.rotate_keys_synced(rotation()).unwrap();
    let b_install_receipt = receipt(&second, &receipt_key, b_outgoing.head);
    second
        .install_outgoing(
            None,
            Some(RotationPassword::Current(PASSWORD)),
            &b_install_receipt,
        )
        .unwrap();
    let b_deliveries = second.rotation_deliveries().unwrap();
    let a_blob = b_deliveries
        .iter()
        .find(|delivery| delivery.device == Some(first_epoch1_device))
        .unwrap()
        .blob
        .clone();
    let b_recovery_blob = b_deliveries
        .iter()
        .find(|delivery| delivery.device.is_none())
        .unwrap()
        .blob
        .clone();
    second.clear_rotation_deliveries().unwrap();
    assert_eq!(second.epoch(), 2);

    let b_entries = appended(&second, base_before_b);
    let b_rekey = head(&second, vault);
    let (_, b_records) = second.sync_state().unwrap().vault_snapshot(vault).unwrap();
    let mut a_pull = first.sync_checkpoint().unwrap();
    a_pull.receive_registry(&b_entries).unwrap();
    a_pull
        .receive_vault(vault, std::slice::from_ref(&b_rekey), b_records.clone())
        .unwrap();
    let a_pull_receipt = sign_receipt(&a_pull, true);
    assert_eq!(
        first.persist_sync(&mut a_pull, &a_pull_receipt, SyncScope::Pull),
        Err(VaultError::RecoveryKeyUnconfirmed)
    );
    assert_eq!(
        first.persist_sync_epoch(
            &mut a_pull,
            &a_pull_receipt,
            &EpochKeys {
                blob: &a_blob,
                recovery_blob: Some(&b_recovery_blob),
                device_key: None,
                password: Some(RotationPassword::Current(PASSWORD)),
            },
        ),
        Err(VaultError::RecoveryKeyUnconfirmed)
    );
    assert_eq!(first.epoch(), 1);
    assert!(first.pending_recovery_key().unwrap().unwrap().encode() == replacement.encode());
    drop(first);
    let by_recovery = VaultStore::unlock(&fixture.path, Unlock::RecoveryKey(&replacement)).unwrap();
    assert_eq!(by_recovery.epoch(), 1);
    assert!(
        by_recovery
            .pending_recovery_key()
            .unwrap()
            .unwrap()
            .encode()
            == replacement.encode()
    );
    drop(by_recovery);

    let mut reopened = VaultStore::unlock(&fixture.path, Unlock::Password(PASSWORD)).unwrap();
    reopened.confirm_recovery_key().unwrap();
    let mut a_pull = reopened.sync_checkpoint().unwrap();
    a_pull.receive_registry(&b_entries).unwrap();
    a_pull
        .receive_vault(vault, std::slice::from_ref(&b_rekey), b_records)
        .unwrap();
    let a_pull_receipt = sign_receipt(&a_pull, true);
    reopened
        .persist_sync_epoch(
            &mut a_pull,
            &a_pull_receipt,
            &EpochKeys {
                blob: &a_blob,
                recovery_blob: Some(&b_recovery_blob),
                device_key: None,
                password: Some(RotationPassword::Current(PASSWORD)),
            },
        )
        .unwrap();
    assert_eq!(reopened.epoch(), 2);
    drop(reopened);
    let at_epoch2 = VaultStore::unlock(&fixture.path, Unlock::RecoveryKey(&replacement)).unwrap();
    assert_eq!(at_epoch2.epoch(), 2);
}

#[test]
fn resuming_an_interrupted_revoke_stores_a_working_pending_recovery_key() {
    use super::rotation::Stage;

    let fixture = fixture();
    let mut store = VaultStore::create(&fixture.path, password()).unwrap();
    let original_key = store.create_recovery_key().unwrap();
    store.mark_recovery_key_displayed().unwrap();
    let (paired, _) = super::tests::paired_device(&mut store);
    let unused = RecoveryKey::generate().unwrap();

    let interrupted = store.rotate_with(
        &Rotation {
            recovery: RotationRecovery::Replace(&unused),
            device_key: None,
            password: Some(RotationPassword::Current(PASSWORD)),
        },
        Some(paired),
        None,
        |stage| match stage {
            Stage::Prepared => Err(VaultError::Storage),
            Stage::Written => Ok(()),
        },
    );
    assert_eq!(interrupted, Err(VaultError::Storage));
    assert!(store.rotation_pending().unwrap());
    assert_eq!(store.epoch(), 0);
    assert!(store.pending_recovery_key().unwrap().is_none());

    store
        .resume_rotation(None, Some(RotationPassword::Current(PASSWORD)))
        .unwrap();
    assert_eq!(store.epoch(), 1);
    assert!(!store.rotation_pending().unwrap());
    assert!(!store.active_devices().contains(&paired));
    let resumed = store.pending_recovery_key().unwrap().unwrap();
    assert_ne!(resumed.encode(), original_key.encode());
    assert_ne!(resumed.encode(), unused.encode());
    drop(store);

    assert!(VaultStore::unlock(&fixture.path, Unlock::RecoveryKey(&original_key)).is_err());
    assert!(VaultStore::unlock(&fixture.path, Unlock::RecoveryKey(&unused)).is_err());
    let unlocked = VaultStore::unlock(&fixture.path, Unlock::RecoveryKey(&resumed)).unwrap();
    assert_eq!(unlocked.epoch(), 1);
    assert!(unlocked.pending_recovery_key().unwrap().unwrap().encode() == resumed.encode());
}

#[test]
fn installing_an_outgoing_rotation_at_a_moved_head_pins_the_moved_receipt_until_pull() {
    use crate::{ID_LEN, ReceiptVault};

    let fixture = fixture();
    let Pair {
        mut first,
        second,
        vault,
        ..
    } = pair(&fixture.path);
    let receipt_key = registered(&mut first);
    let local_vault = first.sync_state().unwrap().vault_head(vault).unwrap();
    let outgoing = first.rotate_keys_synced(rotation()).unwrap();
    let fresh = first.outgoing_signer().unwrap();

    let mut full_registry = first
        .received_registry(&first.connection, &outgoing.entries)
        .unwrap();
    let third_device = DeviceId([0x44; ID_LEN]);
    let third_key = SigningKey::generate().unwrap();
    let third_sealing =
        astra_crypto::SealingKey::from_seed(&astra_crypto::SymmetricKey::from_bytes([0x45; 32]))
            .unwrap();
    let peer_bytes = full_registry
        .append(
            EntryKind::AddDevice {
                device: third_device,
                key: third_key.verifying_key(),
                encryption: Some(third_sealing.public_key()),
                via: Via::Pairing,
            },
            Signer::Device(second.device),
            &[&second.signer],
        )
        .unwrap();
    let moved_head = full_registry.head();

    let account = first.account.account;
    let now = unix_now_ms().unwrap() + 60_000;
    let sign_moved = |registry_head: (u64, Hash), time: u64, vaults: Vec<ReceiptVault>| {
        Receipt::sign(
            &receipt_key,
            "https://example.test",
            account,
            fresh.device(),
            [0x55; 16],
            time,
            registry_head,
            vaults,
        )
        .unwrap()
        .to_cbor()
    };

    let moved_receipt = sign_moved(
        moved_head,
        now + 100,
        vec![ReceiptVault {
            vault,
            seq: local_vault.0,
            hash: local_vault.1,
            counter: 0,
        }],
    );

    assert_eq!(
        first.install_outgoing(
            None,
            Some(RotationPassword::Current(PASSWORD)),
            &moved_receipt,
        ),
        Err(VaultError::Stale)
    );
    let mut forged_tail = peer_bytes.clone();
    *forged_tail.last_mut().unwrap() ^= 1;
    assert!(
        first
            .install_outgoing_at(
                None,
                Some(RotationPassword::Current(PASSWORD)),
                &moved_receipt,
                &[forged_tail],
            )
            .is_err()
    );
    let dropped_vault_receipt = sign_moved(moved_head, now + 100, Vec::new());
    assert_eq!(
        first.install_outgoing_at(
            None,
            Some(RotationPassword::Current(PASSWORD)),
            &dropped_vault_receipt,
            std::slice::from_ref(&peer_bytes),
        ),
        Err(VaultError::Rollback)
    );

    first
        .install_outgoing_at(
            None,
            Some(RotationPassword::Current(PASSWORD)),
            &moved_receipt,
            std::slice::from_ref(&peer_bytes),
        )
        .unwrap();
    assert_eq!(first.epoch(), 1);
    assert_eq!(first.device, fresh.device());
    assert_eq!(first.outgoing_rotation().unwrap(), None);

    let checkpoint = first.sync_checkpoint().unwrap();
    assert_eq!(checkpoint.registry_head(), outgoing.head);
    assert_eq!(
        checkpoint.registry_receipt().map(|r| r.registry),
        Some(moved_head)
    );
    assert_eq!(
        first.rotate_keys_synced(rotation()).err(),
        Some(VaultError::Stale)
    );

    let rollback_receipt = sign_moved(
        outgoing.head,
        now + 200,
        vec![ReceiptVault {
            vault,
            seq: local_vault.0,
            hash: local_vault.1,
            counter: 0,
        }],
    );
    let mut rollback_state = checkpoint.clone();
    assert_eq!(
        first.persist_sync(&mut rollback_state, &rollback_receipt, SyncScope::Pull),
        Err(VaultError::Rollback)
    );

    let mut forked_registry = first.registry.clone();
    let fork_key = SigningKey::generate().unwrap();
    let fork_sealing =
        astra_crypto::SealingKey::from_seed(&astra_crypto::SymmetricKey::from_bytes([0x9a; 32]))
            .unwrap();
    let fork_entry = forked_registry
        .append(
            EntryKind::AddDevice {
                device: DeviceId([0x99; ID_LEN]),
                key: fork_key.verifying_key(),
                encryption: Some(fork_sealing.public_key()),
                via: Via::Pairing,
            },
            Signer::Device(second.device),
            &[&second.signer],
        )
        .unwrap();
    let mut forked_pull = checkpoint.clone();
    forked_pull.receive_registry(&[fork_entry]).unwrap();
    let forked_receipt = sign_moved(
        forked_registry.head(),
        now + 250,
        vec![ReceiptVault {
            vault,
            seq: local_vault.0,
            hash: local_vault.1,
            counter: 0,
        }],
    );
    assert_eq!(
        first.persist_sync(&mut forked_pull, &forked_receipt, SyncScope::Pull),
        Err(VaultError::Rollback)
    );

    let mut pull = checkpoint;
    pull.receive_registry(std::slice::from_ref(&peer_bytes))
        .unwrap();
    let (seq, hash, counter) = pull.vault_head(vault).unwrap();
    let pull_receipt = sign_moved(
        moved_head,
        now + 300,
        vec![ReceiptVault {
            vault,
            seq,
            hash,
            counter,
        }],
    );
    first
        .persist_sync(&mut pull, &pull_receipt, SyncScope::Pull)
        .unwrap();
    let synced = first.sync_checkpoint().unwrap();
    assert_eq!(synced.registry_head(), moved_head);
    assert_eq!(
        synced.registry_receipt().map(|r| r.registry),
        Some(moved_head)
    );
    assert!(first.active_devices().contains(&third_device));
}

#[test]
fn a_superseded_rotation_is_cancelled_only_on_a_verified_tail_without_the_new_device() {
    use crate::ID_LEN;

    let fixture = fixture();
    let Pair {
        mut first, second, ..
    } = pair(&fixture.path);
    registered(&mut first);
    let base = first.registry.head();
    let outgoing = first.rotate_keys_synced(rotation()).unwrap();

    assert_eq!(
        first.cancel_superseded_rotation(outgoing.head, &outgoing.entries),
        Err(VaultError::Tampered)
    );
    assert!(first.outgoing_rotation().unwrap().is_some());

    let mut peer_registry = first.registry.clone();
    let peer_key = SigningKey::generate().unwrap();
    let peer_sealing =
        astra_crypto::SealingKey::from_seed(&astra_crypto::SymmetricKey::from_bytes([0x46; 32]))
            .unwrap();
    let peer_bytes = peer_registry
        .append(
            EntryKind::AddDevice {
                device: DeviceId([0x47; ID_LEN]),
                key: peer_key.verifying_key(),
                encryption: Some(peer_sealing.public_key()),
                via: Via::Pairing,
            },
            Signer::Device(second.device),
            &[&second.signer],
        )
        .unwrap();
    let mut forged = peer_bytes.clone();
    *forged.last_mut().unwrap() ^= 1;
    assert!(
        first
            .cancel_superseded_rotation(peer_registry.head(), &[forged])
            .is_err()
    );
    assert_eq!(
        first.cancel_superseded_rotation(base, std::slice::from_ref(&peer_bytes)),
        Err(VaultError::Tampered)
    );
    assert!(first.outgoing_rotation().unwrap().is_some());

    first
        .cancel_superseded_rotation(peer_registry.head(), &[peer_bytes])
        .unwrap();
    assert_eq!(first.outgoing_rotation().unwrap(), None);
}

const OTHER_PASSWORD: &[u8] = b"another horse battery staple";

#[test]
fn an_unsynced_store_still_creates_and_deletes_vaults_and_changes_its_password() {
    let fixture = fixture();
    let mut store = VaultStore::create(&fixture.path, password()).unwrap();
    let work = store.create_vault("Work").unwrap();
    store.delete_vault(work, true).unwrap();
    store
        .set_master_password(OTHER_PASSWORD, Argon2Profile::Constrained, None)
        .unwrap();
}

#[test]
fn a_synced_store_refuses_every_call_that_would_write_an_unuploaded_registry_entry() {
    let fixture = fixture();
    let mut store = VaultStore::create(&fixture.path, password()).unwrap();
    let work = store.create_vault("Work").unwrap();

    let source_path = fixture.path.with_file_name("source.sqlite");
    let mut source = VaultStore::create(&source_path, password()).unwrap();
    source.create_vault("Other").unwrap();
    let backup = source
        .create_backup(BackupProtection::Password(PASSWORD), None)
        .unwrap();
    let contents = BackupFile::from_bytes(&backup)
        .unwrap()
        .open(BackupUnlock::Password(PASSWORD))
        .unwrap();
    registered(&mut store);
    let preview = store.preview_restore(&contents).unwrap();
    assert!(preview.report().vaults_created > 0);
    let registry = db::registry(&store.connection).unwrap();
    let vaults = store.vaults().len();

    assert_eq!(store.create_vault("Home"), Err(VaultError::SyncRequired));
    assert_eq!(
        store.delete_vault(work, true),
        Err(VaultError::SyncRequired)
    );
    assert_eq!(
        store.set_master_password(OTHER_PASSWORD, Argon2Profile::Constrained, None),
        Err(VaultError::SyncRequired)
    );
    assert_eq!(
        store.apply_restore(preview).err(),
        Some(VaultError::SyncRequired)
    );

    assert_eq!(db::registry(&store.connection).unwrap(), registry);
    assert_eq!(store.vaults().len(), vaults);
    assert!(store.vault(work).is_some());
}

#[test]
fn a_synced_store_still_restores_entries_that_create_no_vault() {
    let fixture = fixture();
    let mut store = VaultStore::create(&fixture.path, password()).unwrap();
    let personal = store.personal_vault();
    let otp = OtpUri::parse("otpauth://totp/Kept?secret=JBSWY3DPEHPK3PXP").unwrap();
    store.add_entry(personal, otp, false).unwrap();
    let backup = store
        .create_backup(BackupProtection::Password(PASSWORD), None)
        .unwrap();
    let contents = BackupFile::from_bytes(&backup)
        .unwrap()
        .open(BackupUnlock::Password(PASSWORD))
        .unwrap();
    registered(&mut store);
    let registry = db::registry(&store.connection).unwrap();
    let preview = store.preview_restore(&contents).unwrap();
    assert_eq!(preview.report().vaults_created, 0);
    store.apply_restore(preview).unwrap();
    assert_eq!(db::registry(&store.connection).unwrap(), registry);
}

#[test]
fn a_synced_enrolled_device_refuses_a_new_device_key_but_may_set_its_first_password() {
    let fixture = fixture();
    let key = super::tests::FixedKey::fixed();
    let mut store = VaultStore::create(&fixture.path, Protection::Device(&key)).unwrap();
    registered(&mut store);
    let registry = db::registry(&store.connection).unwrap();

    assert!(!store.needs_device_enrolment());
    assert_eq!(
        store.set_device_key(&key, Some(Unlock::Device(&key))),
        Err(VaultError::SyncRequired)
    );
    assert_eq!(db::registry(&store.connection).unwrap(), registry);

    store
        .set_master_password(PASSWORD, Argon2Profile::Constrained, Some(&key))
        .unwrap();
    assert_eq!(db::registry(&store.connection).unwrap(), registry);
    assert_eq!(
        store.set_master_password(OTHER_PASSWORD, Argon2Profile::Constrained, Some(&key)),
        Err(VaultError::SyncRequired)
    );
}

#[test]
fn a_vault_created_before_a_rotation_is_received_whole_after_it() {
    let fixture = fixture();
    let Pair {
        mut first,
        second,
        base,
        ..
    } = pair(&fixture.path);
    let added = first.create_vault("Added before the rotation").unwrap();
    first.rotate_keys(rotation()).unwrap();
    let commits = db::commits(&first.connection, added).unwrap();
    assert!(
        Commit::from_cbor(commits.last().unwrap())
            .unwrap()
            .header()
            .rekey
    );
    assert!(!Commit::from_cbor(&commits[0]).unwrap().header().rekey);
    let (_, records) = first.sync_state().unwrap().vault_snapshot(added).unwrap();

    let mut state = second.sync_state().unwrap();
    state.receive_registry(&appended(&first, base)).unwrap();
    assert_eq!(state.epoch(), first.epoch());
    assert_eq!(
        state
            .clone()
            .receive_vault(added, &commits[commits.len() - 1..], records.clone()),
        Err(VaultError::InvalidField)
    );
    state.receive_vault(added, &commits, records).unwrap();
    assert!(state.is_rekey_head(added));
}

#[test]
fn a_first_receive_stuck_at_a_stale_epoch_is_refused() {
    let fixture = fixture();
    let Pair {
        mut first,
        second,
        base,
        ..
    } = pair(&fixture.path);
    let added = first.create_vault("Added before the rotation").unwrap();
    let (_, before_records) = first.sync_state().unwrap().vault_snapshot(added).unwrap();
    first.rotate_keys(rotation()).unwrap();
    let commits = db::commits(&first.connection, added).unwrap();
    assert!(commits.len() >= 2);
    assert!(
        Commit::from_cbor(commits.last().unwrap())
            .unwrap()
            .header()
            .rekey
    );

    let mut state = second.sync_state().unwrap();
    state.receive_registry(&appended(&first, base)).unwrap();
    assert_eq!(state.epoch(), first.epoch());
    assert_eq!(
        state.receive_vault(added, &commits[..commits.len() - 1], before_records),
        Err(VaultError::Tampered)
    );
}

#[test]
fn a_commit_whose_cited_registry_entry_has_the_wrong_epoch_is_refused() {
    let fixture = fixture();
    let Pair {
        mut first,
        second,
        vault,
        base,
    } = pair(&fixture.path);
    let added = first.create_vault("Added before the rotation").unwrap();
    let (old_device, old_signer) = super::tests::paired_device(&mut first);
    let old_registry = first.registry.head();
    first.rotate_keys(rotation()).unwrap();
    let commits = db::commits(&first.connection, added).unwrap();
    let opened = &first.vaults[&added];

    let mut state = second.sync_state().unwrap();
    state.receive_registry(&appended(&first, base)).unwrap();
    assert_eq!(state.epoch(), first.epoch());

    let mut bad_genesis =
        CommitHeader::after(None, added, opened.vault.kind(), old_device).unwrap();
    bad_genesis.epoch = first.epoch();
    bad_genesis.registry = old_registry;
    bad_genesis.vault_key = Commit::from_cbor(&commits[0]).unwrap().header().vault_key;
    bad_genesis.records = (
        0,
        crate::commit::record_set_digest(added, first.epoch(), &[]),
    );
    let bad_genesis = Commit::seal(&old_signer, bad_genesis, &opened.key, &opened.vault).unwrap();
    assert_eq!(
        state
            .clone()
            .receive_vault(added, &[bad_genesis.to_cbor()], Vec::new()),
        Err(VaultError::Tampered)
    );

    let personal_head = Commit::from_cbor(&head(&second, vault)).unwrap();
    let personal_opened = &first.vaults[&vault];
    let mut bad_follow = CommitHeader::after(
        Some(&personal_head),
        vault,
        VaultKind::Personal,
        first.device,
    )
    .unwrap();
    bad_follow.epoch = personal_head.header().epoch;
    bad_follow.registry = first.registry.head();
    bad_follow.records = personal_head.header().records;
    let bad_follow = Commit::seal(
        &first.signer,
        bad_follow,
        &personal_opened.key,
        &personal_opened.vault,
    )
    .unwrap();
    assert_eq!(
        state.receive_vault(vault, &[bad_follow.to_cbor()], Vec::new()),
        Err(VaultError::Tampered)
    );
}

fn acknowledge_push(
    store: &mut VaultStore,
    key: &SigningKey,
    state: &mut SyncState,
    vault: VaultId,
) {
    let (seq, hash, counter) = state.vault_head(vault).unwrap();
    let receipt = Receipt::sign(
        key,
        "https://example.test",
        state.account(),
        state.device(),
        [0; crate::JTI_LEN],
        unix_now_ms().unwrap() + 1,
        state.registry_head(),
        vec![crate::ReceiptVault {
            vault,
            seq,
            hash,
            counter,
        }],
    )
    .unwrap()
    .to_cbor();
    store
        .persist_sync(state, &receipt, SyncScope::Push(vault))
        .unwrap();
}

#[test]
fn a_waiting_synced_rotation_refuses_vault_changes_and_still_installs() {
    let fixture = fixture();
    let Pair {
        mut first, vault, ..
    } = pair(&fixture.path);
    let hotp = OtpUri::parse("otpauth://hotp/Counter?secret=JBSWY3DPEHPK3PXP&counter=4").unwrap();
    let AddOutcome::Added(counter) = first.add_entry(vault, hotp, false).unwrap() else {
        panic!("the counter entry was not added");
    };
    let receipt_key = registered(&mut first);
    let mut pushed = first.sync_checkpoint().unwrap();
    acknowledge_push(&mut first, &receipt_key, &mut pushed, vault);
    let (edited, _) = first.entries(vault).unwrap()[0];
    let outgoing = first.rotate_keys_synced(rotation()).unwrap();
    let heads = first.account.vaults.clone();
    let late = || OtpUri::parse("otpauth://totp/Late?secret=JBSWY3DPEHPK3PXP").unwrap();

    let added = first.add_entry(vault, late(), false).err();
    let renamed = first
        .edit_entry(vault, edited, EntryEdit::Name(Some("Renamed".into())))
        .err();
    let trashed = first.trash_entry(vault, edited).err();
    let code = first.next_counter_code(vault, counter).err();
    let favourite = first.set_favourite(vault, edited, true).err();
    drop(first);
    let mut first = VaultStore::unlock(&fixture.path, Unlock::Password(PASSWORD)).unwrap();
    let reopened = first.add_entry(vault, late(), false).err();
    let receipt = receipt(&first, &receipt_key, outgoing.head);
    first
        .install_outgoing(None, Some(RotationPassword::Current(PASSWORD)), &receipt)
        .unwrap();

    for refused in [added, renamed, trashed, code, favourite, reopened] {
        assert_eq!(refused, Some(VaultError::RotationRequired));
    }
    assert_eq!(first.registry.head(), outgoing.head);
    assert_eq!(
        first.entry(vault, counter).unwrap().kind(),
        OtpKind::Hotp { counter: 4 }
    );
    assert!(
        heads
            .iter()
            .all(|(vault, (seq, _))| first.account.vaults[vault].0 == seq + 1)
    );
    let rekey = head(&first, vault);
    let (_, records) = first.sync_state().unwrap().vault_snapshot(vault).unwrap();
    let mut pushed = first.sync_checkpoint().unwrap();
    pushed
        .receive_vault(vault, std::slice::from_ref(&rekey), records)
        .unwrap();
    acknowledge_push(&mut first, &receipt_key, &mut pushed, vault);
    assert!(matches!(
        first.add_entry(vault, late(), false).unwrap(),
        AddOutcome::Added(_)
    ));
    first.next_counter_code(vault, counter).unwrap();
    drop(first);
    let first = VaultStore::unlock(&fixture.path, Unlock::Password(PASSWORD)).unwrap();
    assert_eq!(first.entries(vault).unwrap().len(), 5);
}

#[test]
fn an_installed_rotation_refuses_vault_changes_until_its_rekey_commit_is_pushed() {
    let fixture = fixture();
    let Pair {
        mut first, vault, ..
    } = pair(&fixture.path);
    let hotp = OtpUri::parse("otpauth://hotp/Counter?secret=JBSWY3DPEHPK3PXP&counter=4").unwrap();
    let AddOutcome::Added(counter) = first.add_entry(vault, hotp, false).unwrap() else {
        panic!("the counter entry was not added");
    };
    let receipt_key = registered(&mut first);
    let mut pushed = first.sync_checkpoint().unwrap();
    acknowledge_push(&mut first, &receipt_key, &mut pushed, vault);
    let (edited, _) = first.entries(vault).unwrap()[0];
    let outgoing = first.rotate_keys_synced(rotation()).unwrap();
    let installed = receipt(&first, &receipt_key, outgoing.head);
    first
        .install_outgoing(None, Some(RotationPassword::Current(PASSWORD)), &installed)
        .unwrap();
    assert!(first.rekey_unsent().unwrap());
    let late = || OtpUri::parse("otpauth://totp/Late?secret=JBSWY3DPEHPK3PXP").unwrap();

    let added = first.add_entry(vault, late(), false).err();
    let renamed = first
        .edit_entry(vault, edited, EntryEdit::Name(Some("Renamed".into())))
        .err();
    let trashed = first.trash_entry(vault, edited).err();
    let code = first.next_counter_code(vault, counter).err();
    let favourite = first.set_favourite(vault, edited, true).err();
    drop(first);
    let mut first = VaultStore::unlock(&fixture.path, Unlock::Password(PASSWORD)).unwrap();
    assert!(first.rekey_unsent().unwrap());
    let reopened = first.add_entry(vault, late(), false).err();
    for refused in [added, renamed, trashed, code, favourite, reopened] {
        assert_eq!(refused, Some(VaultError::RotationRequired));
    }
    assert_eq!(
        first.entry(vault, counter).unwrap().kind(),
        OtpKind::Hotp { counter: 4 }
    );

    let mut pulled = first.sync_checkpoint().unwrap();
    let (seq, hash, pinned) = pulled.vault_head(vault).unwrap();
    let pull_receipt = Receipt::sign(
        &receipt_key,
        "https://example.test",
        pulled.account(),
        pulled.device(),
        [0; crate::JTI_LEN],
        unix_now_ms().unwrap(),
        pulled.registry_head(),
        vec![crate::ReceiptVault {
            vault,
            seq,
            hash,
            counter: pinned,
        }],
    )
    .unwrap()
    .to_cbor();
    first
        .persist_sync(&mut pulled, &pull_receipt, SyncScope::Pull)
        .unwrap();
    assert!(first.rekey_unsent().unwrap());

    let rekey = head(&first, vault);
    let (_, records) = first.sync_state().unwrap().vault_snapshot(vault).unwrap();
    let mut pushed = first.sync_checkpoint().unwrap();
    pushed
        .receive_vault(vault, std::slice::from_ref(&rekey), records)
        .unwrap();
    acknowledge_push(&mut first, &receipt_key, &mut pushed, vault);
    assert!(!first.rekey_unsent().unwrap());
    assert!(matches!(
        first.add_entry(vault, late(), false).unwrap(),
        AddOutcome::Added(_)
    ));
    first.next_counter_code(vault, counter).unwrap();
    assert_eq!(
        first.entry(vault, counter).unwrap().kind(),
        OtpKind::Hotp { counter: 5 }
    );
}

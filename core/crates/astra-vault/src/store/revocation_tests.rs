use astra_crypto::SigningKey;

use super::tests::fixture;
use super::*;
use crate::Receipt;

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

fn registered(store: &mut VaultStore) -> SigningKey {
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
            password: Some(RotationPassword::New(
                replacement,
                Argon2Profile::Constrained,
            )),
        })
        .unwrap();
    let receipt = receipt(&first, &receipt_key, outgoing.head);
    assert_eq!(
        first.install_outgoing(None, Some(RotationPassword::Current(PASSWORD)), &receipt),
        Err(VaultError::PasswordChangeRequired)
    );
    first
        .install_outgoing(
            None,
            Some(RotationPassword::New(
                replacement,
                Argon2Profile::Constrained,
            )),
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
        .prepare_rotation(&RotationRecovery::None, Some(revoked), false, false)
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

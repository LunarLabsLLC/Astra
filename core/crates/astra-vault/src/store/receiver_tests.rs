use astra_crypto::{SealingKey, SigningKey, Suite};
use serde_bytes::ByteBuf;

use super::rotation::{Stage, open_rotation_blob};
use super::tests::{FixedKey, add_devices, fixture};
use super::*;

const PASSWORD: &[u8] = b"correct horse battery";

fn password() -> Protection<'static> {
    Protection::Password(PASSWORD, Argon2Profile::Constrained)
}

fn pair(store: &mut VaultStore) -> (DeviceId, SigningKey, SymmetricKey) {
    pair_with(store, Suite::SEALING)
}

fn pair_with(store: &mut VaultStore, suite: Suite) -> (DeviceId, SigningKey, SymmetricKey) {
    let device = DeviceId(crate::envelope::random_id().unwrap());
    let key = SigningKey::generate().unwrap();
    let seed = SymmetricKey::generate().unwrap();
    let entry = store
        .registry
        .clone()
        .append(
            EntryKind::AddDevice {
                device,
                key: key.verifying_key(),
                encryption: Some(
                    SealingKey::from_seed_for_suite(suite, &seed)
                        .unwrap()
                        .public_key(),
                ),
                via: Via::Pairing,
            },
            Signer::Device(store.device),
            &[&store.signer],
        )
        .unwrap();
    store.apply(vec![Change::Registry(entry)]).unwrap();
    (device, key, seed)
}

fn received(store: &VaultStore, entry: Vec<u8>) -> Result<Registry, VaultError> {
    store.received_registry(&store.connection, &[entry])
}

fn confirmed_recovery_key(store: &mut VaultStore) -> RecoveryKey {
    let recovery_key = store.create_recovery_key().unwrap();
    store.mark_recovery_key_displayed().unwrap();
    recovery_key
}

#[test]
fn a_retirement_below_a_pinned_counter_is_refused_and_the_store_still_opens() {
    let fixture = fixture();
    let mut store = VaultStore::create(&fixture.path, password()).unwrap();
    let victim = store.device;
    let (other, other_key, _) = pair(&mut store);
    store
        .create_vault("written after the other device joined")
        .unwrap();
    let replace = |last| {
        store.registry.clone().append(
            EntryKind::ReplaceDevice {
                old: victim,
                new: other,
                last,
            },
            Signer::Device(other),
            &[&other_key, &store.signer],
        )
    };
    let low = replace(BTreeMap::new()).unwrap();
    assert_eq!(
        received(&store, low).err(),
        Some(VaultError::RetirementBelowPin)
    );
    let revoke = store
        .registry
        .clone()
        .append(
            EntryKind::RevokeDevice {
                device: victim,
                last: BTreeMap::new(),
            },
            Signer::Device(other),
            &[&other_key],
        )
        .unwrap();
    assert_eq!(
        received(&store, revoke).err(),
        Some(VaultError::RetirementBelowPin)
    );
    let single = store.registry.signed_unchecked(
        EntryKind::ReplaceDevice {
            old: victim,
            new: other,
            last: final_counters(&store.vaults, victim),
        },
        Signer::Device(other),
        &[&other_key],
    );
    assert_eq!(
        received(&store, single).err(),
        Some(VaultError::UnknownSigner)
    );
    let forged_low = store.registry.signed_unchecked(
        EntryKind::RevokeDevice {
            device: victim,
            last: BTreeMap::new(),
        },
        Signer::Device(other),
        &[&SigningKey::generate().unwrap()],
    );
    assert_eq!(
        received(&store, forged_low).err(),
        Some(VaultError::Tampered)
    );
    let honest = replace(final_counters(&store.vaults, victim)).unwrap();
    assert!(received(&store, honest).unwrap().active(victim).is_none());
    drop(store);
    let reopened = VaultStore::unlock(&fixture.path, Unlock::Password(PASSWORD)).unwrap();
    assert_eq!(reopened.device, victim);
    assert!(!reopened.is_read_only());
}

#[test]
fn a_received_batch_that_ends_over_the_device_cap_is_refused() {
    let fixture = fixture();
    let mut store = VaultStore::create(&fixture.path, password()).unwrap();
    let recovery_key = confirmed_recovery_key(&mut store);
    add_devices(&mut store, crate::registry::MAX_ACTIVE_DEVICES - 1);
    let over = store
        .registry
        .clone()
        .append(
            EntryKind::AddDevice {
                device: DeviceId(crate::envelope::random_id().unwrap()),
                key: SigningKey::generate().unwrap().verifying_key(),
                encryption: public_of(&SymmetricKey::generate().unwrap()),
                via: Via::Pairing,
            },
            Signer::Device(store.device),
            &[&store.signer],
        )
        .unwrap();
    assert_eq!(
        received(&store, over.clone()).err(),
        Some(VaultError::TooLarge)
    );
    assert_eq!(
        store.apply(vec![Change::Registry(over)]).err(),
        Some(VaultError::TooLarge)
    );
    drop(store);
    assert!(VaultStore::unlock(&fixture.path, Unlock::Password(PASSWORD)).is_ok());
    assert!(VaultStore::unlock(&fixture.path, Unlock::RecoveryKey(&recovery_key)).is_ok());
}

#[test]
fn the_no_credential_enrolment_allowance_ends_at_the_first_write_or_after_the_window() {
    let fixture = fixture();
    let key = FixedKey::fixed();
    let mut store = VaultStore::create(&fixture.path, Protection::Device(&key)).unwrap();
    let recovery_key = confirmed_recovery_key(&mut store);
    drop(store);
    let mut session =
        VaultStore::unlock(&fixture.path, Unlock::RecoveryKey(&recovery_key)).unwrap();
    session.create_vault("written before enrolling").unwrap();
    assert!(session.needs_device_enrolment());
    assert_eq!(
        session.set_device_key(&FixedKey::fixed(), None).err(),
        Some(VaultError::CredentialRequired)
    );
    drop(session);
    let mut session =
        VaultStore::unlock(&fixture.path, Unlock::RecoveryKey(&recovery_key)).unwrap();
    session.enrolment_until = Some((std::time::Instant::now(), u64::MAX));
    assert_eq!(
        session.set_device_key(&FixedKey::fixed(), None).err(),
        Some(VaultError::CredentialRequired)
    );
    drop(session);
    let mut slept = VaultStore::unlock(&fixture.path, Unlock::RecoveryKey(&recovery_key)).unwrap();
    let (deadline, _) = slept.enrolment_until.unwrap();
    slept.enrolment_until = Some((deadline, unix_now()));
    assert_eq!(
        slept.set_device_key(&FixedKey::fixed(), None).err(),
        Some(VaultError::CredentialRequired)
    );
    drop(slept);
    let mut session =
        VaultStore::unlock(&fixture.path, Unlock::RecoveryKey(&recovery_key)).unwrap();
    session.set_device_key(&FixedKey::fixed(), None).unwrap();
    assert!(!session.needs_device_enrolment());
}

#[test]
fn a_resumed_rotation_refuses_a_skipped_recovery_key() {
    let fixture = fixture();
    let mut store = VaultStore::create(&fixture.path, password()).unwrap();
    let confirmed = confirmed_recovery_key(&mut store);
    let interrupted = store.rotate_with(
        &Rotation {
            recovery: RotationRecovery::Entered(&confirmed),
            device_key: None,
            password: Some(RotationPassword::Current(PASSWORD)),
        },
        None,
        None,
        |stage| match stage {
            Stage::Prepared => Err(VaultError::Storage),
            Stage::Written => Ok(()),
        },
    );
    assert_eq!(interrupted.err(), Some(VaultError::Storage));
    store.hold_recovery_unconfirmed(&confirmed).unwrap();
    assert_eq!(
        store
            .resume_rotation(None, Some(RotationPassword::Current(PASSWORD)))
            .err(),
        Some(VaultError::RecoveryKeyUnconfirmed)
    );
    assert_eq!(store.epoch(), 0);
}

#[test]
fn a_fallback_device_that_wrote_is_revoked_at_the_next_rotation() {
    let fixture = fixture();
    let mut store = VaultStore::create(&fixture.path, password()).unwrap();
    let recovery_key = confirmed_recovery_key(&mut store);
    drop(store);
    let mut by_recovery =
        VaultStore::unlock(&fixture.path, Unlock::RecoveryKey(&recovery_key)).unwrap();
    by_recovery.create_vault("written by the fallback").unwrap();
    let fallback = by_recovery.device;
    let written = final_counters(&by_recovery.vaults, fallback);
    drop(by_recovery);
    let mut store = VaultStore::unlock(&fixture.path, Unlock::Password(PASSWORD)).unwrap();
    assert!(store.registry.active(fallback).is_some());
    store
        .rotate_keys(Rotation {
            recovery: RotationRecovery::Entered(&recovery_key),
            device_key: None,
            password: Some(RotationPassword::Current(PASSWORD)),
        })
        .unwrap();
    assert!(store.registry.active(fallback).is_none());
    assert_eq!(store.active_devices(), [store.device]);
    let revoked = db::registry(&store.connection)
        .unwrap()
        .iter()
        .map(|bytes| RegistryEntry::from_cbor(bytes).unwrap())
        .find_map(|entry| match entry.kind {
            EntryKind::RevokeDevice { device, last } if device == fallback => Some(last),
            _ => None,
        });
    assert_eq!(revoked, Some(written));
    drop(store);
    assert!(VaultStore::unlock(&fixture.path, Unlock::RecoveryKey(&recovery_key)).is_ok());
}

#[test]
fn a_rotation_seals_the_new_user_key_to_every_other_active_device_in_its_own_suite() {
    let fixture = fixture();
    let mut store = VaultStore::create(&fixture.path, password()).unwrap();
    let recovery_key = confirmed_recovery_key(&mut store);
    let others = [Suite::One, Suite::Two].map(|suite| {
        let (device, _, seed) = pair_with(&mut store, suite);
        (device, (suite, seed))
    });
    let others = BTreeMap::from(others);
    store
        .rotate_keys(Rotation {
            recovery: RotationRecovery::Entered(&recovery_key),
            device_key: None,
            password: Some(RotationPassword::Current(PASSWORD)),
        })
        .unwrap();
    let epoch = db::registry(&store.connection)
        .unwrap()
        .iter()
        .rev()
        .map(|bytes| RegistryEntry::from_cbor(bytes).unwrap())
        .find_map(|entry| match entry.kind {
            EntryKind::Epoch {
                user_key,
                uek,
                ask,
                sealed,
                ..
            } => Some((user_key, uek, ask, sealed)),
            _ => None,
        })
        .unwrap();
    let (user_key, uek, ask, sealed) = epoch;
    assert_eq!(user_key, store.user_key.user_key_id());
    assert_eq!(Ok((uek, ask)), store.keyring.public_keys(Suite::SEALING));
    assert!(sealed.keys().eq(others.keys()));
    let slot = db::slot(&store.connection, ROTATION_BLOBS_SLOT)
        .unwrap()
        .unwrap();
    let blobs: Vec<ByteBuf> = crate::cbor::decode_canonical(&slot, 4096).unwrap();
    assert_eq!(blobs.len(), others.len());
    for (device, (suite, seed)) in &others {
        let blob_hash = sealed[device];
        let blob = blobs.iter().find(|blob| sha256(blob) == blob_hash).unwrap();
        let expected = super::rotation::ExpectedRotationBlob {
            account: store.registry.account(),
            epoch: store.epoch(),
            device: *device,
            blob_hash,
            user_key_id: store.user_key.user_key_id(),
        };
        let open = |suite| {
            let recipient = SealingKey::from_seed_for_suite(suite, seed).unwrap();
            open_rotation_blob(&recipient, blob, &expected).map(|key| key.user_key_id())
        };
        for other in [Suite::One, Suite::Two] {
            assert_eq!(open(other).is_ok(), other == *suite);
        }
        assert_eq!(open(*suite), Ok(store.user_key.user_key_id()));
    }
    drop(store);
    assert!(VaultStore::unlock(&fixture.path, Unlock::Password(PASSWORD)).is_ok());
}

#[test]
fn a_recovery_key_works_in_either_sealing_suite() {
    for suite in [Suite::One, Suite::Two] {
        let fixture = fixture();
        let mut store = VaultStore::create(&fixture.path, password()).unwrap();
        let recovery_key = RecoveryKey::generate().unwrap();
        let mut registry = store.registry.clone();
        let (changes, _, public) = store
            .recovery_changes(
                &mut registry,
                &store.keyring,
                &recovery_key,
                true,
                false,
                suite,
            )
            .unwrap();
        assert_eq!(public.suite(), suite);
        store.apply(changes).unwrap();
        drop(store);

        VaultStore::unlock(&fixture.path, Unlock::RecoveryKey(&recovery_key)).unwrap();
        let mut store = VaultStore::unlock(&fixture.path, Unlock::Password(PASSWORD)).unwrap();
        assert!(store.recovery_key_displayed());
        assert_eq!(store.recovery_public(), Some(public));
        let backup = store
            .create_backup(crate::BackupProtection::RecoveryKey, None)
            .unwrap();
        let backup = crate::BackupFile::from_bytes(&backup).unwrap();
        backup
            .open(crate::BackupUnlock::RecoveryKey(&recovery_key))
            .unwrap();
        store
            .rotate_keys(Rotation {
                recovery: RotationRecovery::Entered(&recovery_key),
                device_key: None,
                password: Some(RotationPassword::Current(PASSWORD)),
            })
            .unwrap();
        drop(store);
        VaultStore::unlock(&fixture.path, Unlock::Password(PASSWORD)).unwrap();
        VaultStore::unlock(&fixture.path, Unlock::RecoveryKey(&recovery_key)).unwrap();
    }
}

#[test]
fn a_keyring_entry_that_changes_the_account_keys_is_refused_and_the_store_still_opens() {
    let fixture = fixture();
    let mut store = VaultStore::create(&fixture.path, password()).unwrap();
    let recovery_key = confirmed_recovery_key(&mut store);
    store
        .rotate_keys(Rotation {
            recovery: RotationRecovery::Entered(&recovery_key),
            device_key: None,
            password: Some(RotationPassword::Current(PASSWORD)),
        })
        .unwrap();
    let swapped = Keyring::generate(
        store
            .keyring
            .recovery
            .clone()
            .zip(store.keyring.backup_auth()),
    )
    .unwrap();
    let entry = store
        .registry
        .clone()
        .append(
            EntryKind::Keyring {
                keyring: swapped
                    .seal(&store.user_key, store.registry.account(), store.epoch())
                    .unwrap(),
            },
            Signer::Device(store.device),
            &[&store.signer],
        )
        .unwrap();
    assert_eq!(
        store.apply(vec![Change::Registry(entry)]).err(),
        Some(VaultError::Tampered)
    );
    let junk = store
        .registry
        .clone()
        .append(
            EntryKind::Keyring {
                keyring: crate::registry::SealedKeyring {
                    nonce: astra_crypto::Nonce::from_bytes([7; astra_crypto::NONCE_LEN]),
                    ciphertext: vec![0xcc; 64],
                },
            },
            Signer::Device(store.device),
            &[&store.signer],
        )
        .unwrap();
    assert_eq!(
        store.apply(vec![Change::Registry(junk)]).err(),
        Some(VaultError::Tampered)
    );
    drop(store);
    assert!(VaultStore::unlock(&fixture.path, Unlock::Password(PASSWORD)).is_ok());
}

#[test]
fn a_set_recovery_this_store_did_not_write_is_refused_and_the_store_still_opens() {
    let fixture = fixture();
    let mut store = VaultStore::create(&fixture.path, password()).unwrap();
    let recovery_key = confirmed_recovery_key(&mut store);
    let (other, other_key, _) = pair(&mut store);
    let replacement = RecoveryKey::generate().unwrap();
    let replacement_signer = replacement.signing_key();
    let mut registry = store.registry.clone();
    let set = registry
        .append(
            EntryKind::SetRecovery {
                recovery: Some(Box::new(RecoveryInfo {
                    id: *replacement.recovery_id().as_bytes(),
                    sign: replacement_signer.verifying_key(),
                    blob: [0x77; 32],
                })),
            },
            Signer::Device(other),
            &[&other_key, &replacement_signer],
        )
        .unwrap();
    let keyring = store
        .keyring
        .with_recovery(
            Some(RecoveryPublic {
                seal: replacement
                    .sealing_key_for_suite(Suite::SEALING)
                    .unwrap()
                    .public_key(),
                sign: replacement_signer.verifying_key(),
            }),
            Some(crate::backup::derive_backup_auth(&replacement)),
        )
        .unwrap();
    let ring = registry
        .append(
            EntryKind::Keyring {
                keyring: keyring
                    .seal(&store.user_key, registry.account(), registry.epoch())
                    .unwrap(),
            },
            Signer::Device(other),
            &[&other_key],
        )
        .unwrap();
    assert_eq!(
        received(&store, set.clone()).err(),
        Some(VaultError::InvalidField)
    );
    for batch in [vec![set.clone()], vec![set, ring]] {
        assert_eq!(
            store
                .apply(batch.into_iter().map(Change::Registry).collect())
                .err(),
            Some(VaultError::InvalidField)
        );
    }
    drop(store);
    assert!(VaultStore::unlock(&fixture.path, Unlock::Password(PASSWORD)).is_ok());
    assert!(VaultStore::unlock(&fixture.path, Unlock::RecoveryKey(&recovery_key)).is_ok());
}

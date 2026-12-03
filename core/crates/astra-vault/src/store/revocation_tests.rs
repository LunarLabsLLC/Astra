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

#[test]
fn an_unsent_synced_rotation_is_dropped_and_a_sent_one_waits_for_the_server() {
    let fixture = fixture();
    let Pair {
        mut first, second, ..
    } = pair(&fixture.path);
    let revoked = second.device;
    let receipt_key = SigningKey::generate().unwrap();
    first
        .pin_server("https://example.test", receipt_key.verifying_key())
        .unwrap();
    let mut state = first.sync_checkpoint().unwrap();
    let registered = Receipt::sign(
        &receipt_key,
        "https://example.test",
        state.account(),
        state.device(),
        [0; crate::JTI_LEN],
        unix_now_ms().unwrap(),
        state.registry_head(),
        Vec::new(),
    )
    .unwrap()
    .to_cbor();
    first
        .persist_sync(&mut state, &registered, SyncScope::Registration)
        .unwrap();
    assert!(first.is_synced());
    assert_eq!(
        first.revoke_device_synced(first.device, Unlock::Password(PASSWORD), rotation()),
        Err(VaultError::NotFound)
    );

    first
        .prepare_rotation(&RotationRecovery::None, Some(revoked), false, false)
        .unwrap();
    assert!(first.rotation_pending().unwrap());
    drop(first);
    let mut first = VaultStore::unlock(&fixture.path, Unlock::Password(PASSWORD)).unwrap();
    assert!(!first.rotation_pending().unwrap());
    assert!(first.active_devices().contains(&revoked));

    let outgoing = first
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

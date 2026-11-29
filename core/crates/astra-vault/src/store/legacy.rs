use std::collections::BTreeMap;

use astra_crypto::{
    Argon2Profile, NONCE_LEN, Nonce, PUBLIC_KEY_LEN, Purpose, SIGNATURE_LEN, Signature, SigningKey,
    Suite, SymmetricKey, TAG_LEN, VerifyingKey, sha256,
};
use rusqlite::{Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};

use super::account::{AccountState, Keyring, RecoveryPublic};
use super::{
    ACCOUNT_SLOT, Fallback, RECOVERY_PUBLIC_SLOT, RECOVERY_SLOT, db, new_registry,
    open_recovery_public, slot_digests,
};
use crate::cbor::{decode_canonical, encode};
use crate::commit::{Commit, CommitHeader, record_set_digest};
use crate::registry::{EntryKind, LEGACY_REGISTRY_VERSION, RecoveryInfo, Signer, Via};
use crate::{
    AccountId, DeviceId, FORMAT_VERSION, ID_LEN, StoreId, Vault, VaultError, VaultId, VaultKind,
    WrapContext, WrappedKey,
};

const CHAIN_SLOT: &str = "chain";
const MAX_SLOT_LEN: usize = 64 * 1024;
const MAX_MANIFEST_LEN: usize = crate::MAX_RECORD_LEN + 512;
const MANIFEST_SIGNATURE_LABEL: &[u8] = b"astra/v1/vault-manifest-signature";

struct LegacyVault {
    vault: VaultId,
    wrapped_key: WrappedKey,
    meta: Vault,
    min_suite: u64,
    argon2: Argon2Profile,
}

pub(super) fn migrate(
    connection: &Connection,
    store: StoreId,
    user_key: &SymmetricKey,
    (device, signer): (DeviceId, &SigningKey),
    identity: Option<DeviceId>,
    fallback: Option<&Fallback>,
) -> Result<(), VaultError> {
    let chain = Chain::open(
        user_key,
        store,
        &db::slot(connection, CHAIN_SLOT)?.ok_or(VaultError::NotFound)?,
    )?;
    let vaults = verified_vaults(connection, user_key, &chain)?;
    let recovery_slot = db::slot(connection, RECOVERY_SLOT)?;
    let recovery = match (fallback, &recovery_slot) {
        (Some(Fallback::Recovery(key, id, _)), Some(slot)) => Some((
            RecoveryInfo {
                id: *id,
                sign: key.verifying_key(),
                blob: sha256(slot),
            },
            key,
        )),
        _ => None,
    };
    let recovery_public = match (&recovery, db::slot(connection, RECOVERY_PUBLIC_SLOT)?) {
        (Some((info, _)), Some(slot)) => Some(RecoveryPublic {
            seal: open_recovery_public(user_key, &slot)?,
            sign: info.sign,
        }),
        _ => None,
    };
    let account = AccountId(crate::envelope::random_id()?);
    let keyring = Keyring::generate(recovery_public)?;
    let (mut registry, mut entries) = new_registry(
        account,
        user_key,
        &keyring,
        (device, signer),
        None,
        chain.personal,
        recovery.as_ref().map(|(info, key)| (*info, &***key)),
    )?;
    if let Some(identity) = identity.filter(|identity| *identity != device)
        && let Some(key) = chain.signers.get(&identity)
    {
        let via = match fallback {
            Some(Fallback::Recovery(..)) => Via::Recovery,
            _ => Via::PasswordCredential,
        };
        entries.push(registry.append_versioned(
            LEGACY_REGISTRY_VERSION,
            EntryKind::AddDevice {
                device: identity,
                key: *key,
                encryption: None,
                via,
            },
            Signer::Device(device),
            &[signer],
        )?);
    }
    for legacy in vaults
        .values()
        .filter(|legacy| legacy.vault != chain.personal)
    {
        entries.push(registry.append_versioned(
            LEGACY_REGISTRY_VERSION,
            EntryKind::VaultAdd {
                vault: legacy.vault,
                kind: legacy.meta.kind(),
            },
            Signer::Device(device),
            &[signer],
        )?);
    }
    connection.execute_batch(
        "DROP TABLE vaults; DROP TABLE manifest_floors; DROP TABLE manifest_counters;",
    )?;
    connection.execute_batch(db::ADDED_TABLES)?;
    connection.execute("DELETE FROM slots WHERE name = ?1", [CHAIN_SLOT])?;
    for (seq, entry) in (0..).zip(&entries) {
        db::put_registry(connection, seq, entry)?;
    }
    let mut pins = BTreeMap::new();
    for legacy in vaults.values() {
        let mut header = CommitHeader::after(None, legacy.vault, legacy.meta.kind(), device)?;
        header.registry = registry.head();
        header.vault_key = Some(legacy.wrapped_key);
        header.min_suite = legacy.min_suite;
        header.argon2 = legacy.argon2;
        let leaves = db::leaves(connection, legacy.vault)?;
        header.records = (
            leaves.len() as u64,
            record_set_digest(legacy.vault, header.epoch, &leaves),
        );
        let key = legacy.wrapped_key.unwrap(
            &user_key.derive(Purpose::KeyWrap),
            &WrapContext::VaultKey {
                vault: legacy.vault,
            },
        )?;
        let commit = Commit::seal(signer, header, &key, &legacy.meta)?;
        db::put_commit(connection, legacy.vault, 0, &commit.to_cbor())?;
        pins.insert(legacy.vault, (0, commit.hash()));
    }
    let state = AccountState {
        account,
        generation: chain
            .generation
            .checked_add(1)
            .ok_or(VaultError::InvalidField)?,
        epoch: registry.epoch(),
        registry: registry.head(),
        vaults: pins,
        slots: slot_digests(connection)?,
        fallback: fallback.map(|_| device),
    };
    db::put_slot(connection, ACCOUNT_SLOT, &state.seal(user_key, store)?)?;
    connection.pragma_update(None, "user_version", db::SCHEMA_VERSION)?;
    Ok(())
}

fn verified_vaults(
    connection: &Connection,
    user_key: &SymmetricKey,
    chain: &Chain,
) -> Result<BTreeMap<VaultId, LegacyVault>, VaultError> {
    let mut statement = connection.prepare(
        "SELECT v.vault_id, v.wrapped_key, v.manifest, f.min_suite, f.argon2, f.device_id
         FROM vaults v JOIN manifest_floors f ON f.vault_id = v.vault_id ORDER BY v.vault_id",
    )?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, Vec<u8>>(5)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let mut vaults = BTreeMap::new();
    for (vault, wrapped_key, manifest, min_suite, argon2, latest) in rows {
        let vault = VaultId(vault.try_into().map_err(|_| VaultError::InvalidField)?);
        let manifest = Manifest::from_cbor(&manifest)?;
        let header = manifest.header;
        if header.vault != vault {
            return Err(VaultError::InvalidField);
        }
        let signer = chain
            .signers
            .get(&header.device)
            .ok_or(VaultError::UnknownSigner)?;
        let counter: Option<i64> = connection
            .query_row(
                "SELECT counter FROM manifest_counters WHERE vault_id = ?1 AND device_id = ?2",
                rusqlite::params![vault.0, header.device.0],
                |row| row.get(0),
            )
            .optional()?;
        if chain.heads.get(&vault) != Some(&(header.device, header.counter))
            || latest != header.device.0
            || counter.and_then(|counter| u64::try_from(counter).ok()) != Some(header.counter)
        {
            return Err(VaultError::Rollback);
        }
        if u64::try_from(min_suite).ok() != Some(header.min_suite)
            || Argon2Profile::from_name(&argon2) != Some(header.argon2)
        {
            return Err(VaultError::Downgrade);
        }
        let wrapped_key = WrappedKey::from_cbor(&wrapped_key)?;
        let key = wrapped_key.unwrap(
            &user_key.derive(Purpose::KeyWrap),
            &WrapContext::VaultKey { vault },
        )?;
        let meta = manifest.open(signer, &key)?;
        vaults.insert(
            vault,
            LegacyVault {
                vault,
                wrapped_key,
                meta,
                min_suite: header.min_suite,
                argon2: header.argon2,
            },
        );
    }
    if vaults.len() != chain.heads.len() {
        return Err(VaultError::Rollback);
    }
    if vaults.get(&chain.personal).map(|legacy| legacy.meta.kind()) != Some(VaultKind::Personal) {
        return Err(VaultError::OrganisationVault);
    }
    Ok(vaults)
}

struct Chain {
    personal: VaultId,
    generation: u64,
    signers: BTreeMap<DeviceId, VerifyingKey>,
    heads: BTreeMap<VaultId, (DeviceId, u64)>,
}

impl Chain {
    fn open(user_key: &SymmetricKey, store: StoreId, bytes: &[u8]) -> Result<Self, VaultError> {
        let wire: WireChain = decode_canonical(bytes, MAX_SLOT_LEN)?;
        if wire.v != FORMAT_VERSION {
            return Err(VaultError::UnsupportedVersion);
        }
        let plaintext = astra_crypto::decrypt(
            &user_key.derive(Purpose::KeyWrap),
            &Nonce::from_bytes(wire.nonce.into_array()),
            &WrapContext::SignerChain {
                store,
                generation: wire.generation,
            }
            .aad(),
            &wire.ct,
        )?;
        let contents: WireContents = decode_canonical(plaintext.as_bytes(), MAX_SLOT_LEN)?;
        Ok(Self {
            personal: VaultId(contents.personal.into_array()),
            generation: wire.generation,
            signers: contents
                .signers
                .iter()
                .map(|signer| {
                    Ok((
                        DeviceId(signer.device.into_array()),
                        VerifyingKey::from_bytes(&signer.key.into_array())?,
                    ))
                })
                .collect::<Result<_, VaultError>>()?,
            heads: contents
                .heads
                .iter()
                .map(|head| {
                    (
                        VaultId(head.vault.into_array()),
                        (DeviceId(head.device.into_array()), head.counter),
                    )
                })
                .collect(),
        })
    }
}

#[derive(Clone, Copy)]
struct ManifestHeader {
    vault: VaultId,
    kind: VaultKind,
    device: DeviceId,
    counter: u64,
    min_suite: u64,
    argon2: Argon2Profile,
}

struct Manifest {
    header: ManifestHeader,
    nonce: Nonce,
    ciphertext: Vec<u8>,
    body: Vec<u8>,
    signature: Signature,
}

impl Manifest {
    fn from_cbor(bytes: &[u8]) -> Result<Self, VaultError> {
        let signed: WireSigned = decode_canonical(bytes, MAX_MANIFEST_LEN)?;
        let wire: WireBody = decode_canonical(&signed.body, MAX_MANIFEST_LEN)?;
        if wire.v != FORMAT_VERSION {
            return Err(VaultError::UnsupportedVersion);
        }
        Suite::from_id(wire.min_suite).ok_or(VaultError::UnsupportedSuite)?;
        if wire.ct.len() < TAG_LEN {
            return Err(VaultError::Malformed);
        }
        Ok(Self {
            header: ManifestHeader {
                vault: VaultId(wire.vault.into_array()),
                kind: VaultKind::from_name(&wire.kind).ok_or(VaultError::InvalidField)?,
                device: DeviceId(wire.device.into_array()),
                counter: wire.counter,
                min_suite: wire.min_suite,
                argon2: Argon2Profile::from_name(&wire.argon2).ok_or(VaultError::InvalidField)?,
            },
            nonce: Nonce::from_bytes(wire.nonce.into_array()),
            ciphertext: wire.ct.into_vec(),
            body: signed.body.into_vec(),
            signature: Signature::from_bytes(signed.signature.into_array()),
        })
    }

    fn open(&self, signer: &VerifyingKey, vault_key: &SymmetricKey) -> Result<Vault, VaultError> {
        signer.verify(
            &[MANIFEST_SIGNATURE_LABEL, &self.body].concat(),
            &self.signature,
        )?;
        let meta = astra_crypto::decrypt(
            &vault_key.derive(Purpose::VaultManifest),
            &self.nonce,
            &encode(&(
                crate::commit::META_LABEL,
                FORMAT_VERSION,
                ByteArray::new(self.header.vault.0),
                self.header.kind.name(),
            )),
            &self.ciphertext,
        )?;
        Vault::from_meta_cbor(self.header.kind, meta.as_bytes())
    }
}

#[derive(Serialize, Deserialize)]
struct WireChain {
    v: u64,
    ct: ByteBuf,
    nonce: ByteArray<NONCE_LEN>,
    generation: u64,
}

#[derive(Serialize, Deserialize)]
struct WireContents {
    heads: Vec<WireHead>,
    signers: Vec<WireSigner>,
    personal: ByteArray<ID_LEN>,
}

#[derive(Serialize, Deserialize)]
struct WireHead {
    vault: ByteArray<ID_LEN>,
    device: ByteArray<ID_LEN>,
    counter: u64,
}

#[derive(Serialize, Deserialize)]
struct WireSigner {
    key: ByteArray<PUBLIC_KEY_LEN>,
    device: ByteArray<ID_LEN>,
}

#[derive(Serialize, Deserialize)]
struct WireSigned {
    body: ByteBuf,
    signature: ByteArray<SIGNATURE_LEN>,
}

#[derive(Serialize, Deserialize)]
struct WireBody {
    v: u64,
    ct: ByteBuf,
    kind: String,
    nonce: ByteArray<NONCE_LEN>,
    vault: ByteArray<ID_LEN>,
    argon2: String,
    device: ByteArray<ID_LEN>,
    counter: u64,
    min_suite: u64,
}

use std::path::Path;

use astra_crypto::{Argon2Profile, Purpose, SymmetricKey};
use rusqlite::config::DbConfig;
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};

use crate::{
    DeviceId, Envelope, ID_LEN, ItemId, KeyId, ManifestHistory, RecordContext, SignedManifest,
    VaultError, VaultId, WrapContext, WrappedKey,
};

pub(crate) const SCHEMA_VERSION: i64 = 1;

const SCHEMA: &str = "
CREATE TABLE slots (
    name TEXT PRIMARY KEY,
    data BLOB NOT NULL
) STRICT;
CREATE TABLE vaults (
    vault_id BLOB PRIMARY KEY,
    wrapped_key BLOB NOT NULL,
    manifest BLOB NOT NULL
) STRICT;
CREATE TABLE manifest_floors (
    vault_id BLOB PRIMARY KEY,
    min_suite INTEGER NOT NULL,
    argon2 TEXT NOT NULL,
    device_id BLOB NOT NULL
) STRICT;
CREATE TABLE manifest_counters (
    vault_id BLOB NOT NULL,
    device_id BLOB NOT NULL,
    counter INTEGER NOT NULL,
    body BLOB NOT NULL,
    PRIMARY KEY (vault_id, device_id)
) STRICT;
CREATE TABLE records (
    vault_id BLOB NOT NULL,
    item_id BLOB NOT NULL,
    version INTEGER NOT NULL,
    wrapped_key BLOB NOT NULL,
    envelope BLOB NOT NULL,
    PRIMARY KEY (vault_id, item_id)
) STRICT;
";

pub(crate) struct NewFile<'a> {
    path: &'a Path,
    keep: bool,
}

impl NewFile<'_> {
    pub(crate) fn keep(mut self) {
        self.keep = true;
    }
}

impl Drop for NewFile<'_> {
    fn drop(&mut self) {
        if !self.keep {
            remove(self.path);
        }
    }
}

pub(crate) fn create(path: &Path) -> Result<(Connection, NewFile<'_>), VaultError> {
    create_private_file(path)?;
    let file = NewFile { path, keep: false };
    check_permissions(path)?;
    let connection = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    configure(&connection)?;
    connection.execute_batch(SCHEMA)?;
    connection.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    Ok((connection, file))
}

pub(crate) fn remove(path: &Path) {
    for suffix in ["", "-journal", "-wal", "-shm"] {
        let mut file = path.as_os_str().to_owned();
        file.push(suffix);
        let _ = std::fs::remove_file(file);
    }
}

fn create_private_file(path: &Path) -> Result<(), VaultError> {
    let mut directory = std::fs::DirBuilder::new();
    let mut file = std::fs::OpenOptions::new();
    file.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        directory.mode(0o700);
        file.mode(0o600);
    }
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        directory
            .recursive(true)
            .create(parent)
            .map_err(|_| VaultError::Storage)?;
    }
    file.open(path)
        .map(drop)
        .map_err(|error| match error.kind() {
            std::io::ErrorKind::AlreadyExists => VaultError::AlreadyExists,
            _ => VaultError::Storage,
        })
}

pub(crate) fn open(path: &Path) -> Result<Connection, VaultError> {
    check_permissions(path)?;
    let connection = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    configure(&connection)?;
    let checks: Vec<String> = connection
        .prepare("SELECT * FROM pragma_integrity_check")?
        .query_map([], |row| row.get(0))?
        .collect::<Result<_, _>>()?;
    if checks != ["ok"] {
        return Err(VaultError::Tampered);
    }
    let version: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if version != SCHEMA_VERSION {
        return Err(VaultError::UnsupportedVersion);
    }
    let expected = Connection::open_in_memory()?;
    expected.execute_batch(SCHEMA)?;
    if schema(&connection)? != schema(&expected)? {
        return Err(VaultError::Tampered);
    }
    Ok(connection)
}

#[cfg(unix)]
fn check_permissions(path: &Path) -> Result<(), VaultError> {
    use std::os::unix::fs::PermissionsExt;
    let mode = |path: &Path| {
        std::fs::metadata(path)
            .map(|metadata| metadata.permissions().mode())
            .map_err(|_| VaultError::Storage)
    };
    let directory = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if mode(path)? & 0o022 != 0 || mode(directory)? & 0o002 != 0 {
        return Err(VaultError::InsecurePermissions);
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_permissions(_: &Path) -> Result<(), VaultError> {
    Ok(())
}

fn configure(connection: &Connection) -> Result<(), VaultError> {
    for (config, enabled) in [
        (DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true),
        (DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, false),
        (DbConfig::SQLITE_DBCONFIG_ENABLE_VIEW, false),
        (DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false),
        (DbConfig::SQLITE_DBCONFIG_ENABLE_FKEY, false),
    ] {
        if connection.set_db_config(config, enabled)? != enabled {
            return Err(VaultError::Storage);
        }
    }
    if journal_mode(connection)? != JOURNAL_MODE {
        return Err(VaultError::Tampered);
    }
    connection.pragma_update(None, "journal_mode", JOURNAL_MODE)?;
    if journal_mode(connection)? != JOURNAL_MODE {
        return Err(VaultError::Storage);
    }
    for (pragma, value) in [
        ("secure_delete", 1),
        ("trusted_schema", 0),
        ("recursive_triggers", 0),
        ("foreign_keys", 0),
        ("cell_size_check", 1),
        ("mmap_size", 0),
    ] {
        connection.pragma_update(None, pragma, value)?;
        let actual: i64 = connection.pragma_query_value(None, pragma, |row| row.get(0))?;
        if actual != value {
            return Err(VaultError::Storage);
        }
    }
    Ok(())
}

const JOURNAL_MODE: &str = "delete";

fn journal_mode(connection: &Connection) -> Result<String, VaultError> {
    Ok(connection
        .pragma_query_value(None, "journal_mode", |row| row.get::<_, String>(0))?
        .to_lowercase())
}

fn one_row(changed: usize) -> Result<(), VaultError> {
    if changed == 1 {
        Ok(())
    } else {
        Err(VaultError::Tampered)
    }
}

type SchemaRow = (String, String, String, Option<String>);

fn schema(connection: &Connection) -> Result<Vec<SchemaRow>, VaultError> {
    let mut statement = connection
        .prepare("SELECT type, name, tbl_name, sql FROM sqlite_schema ORDER BY type, name")?;
    let rows = statement
        .query_map([], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })?
        .collect::<Result<_, _>>()?;
    Ok(rows)
}

pub(crate) fn slot(connection: &Connection, name: &str) -> Result<Option<Vec<u8>>, VaultError> {
    Ok(connection
        .query_row("SELECT data FROM slots WHERE name = ?1", [name], |row| {
            row.get(0)
        })
        .optional()?)
}

pub(crate) fn put_slot(connection: &Connection, name: &str, data: &[u8]) -> Result<(), VaultError> {
    one_row(connection.execute(
        "INSERT INTO slots (name, data) VALUES (?1, ?2) ON CONFLICT (name) DO UPDATE SET data = excluded.data",
        params![name, data],
    )?)
}

pub(crate) fn put_vault(
    connection: &Connection,
    vault: VaultId,
    wrapped_key: &WrappedKey,
    manifest: &SignedManifest,
    history: &ManifestHistory,
) -> Result<(), VaultError> {
    one_row(connection.execute(
        "INSERT INTO vaults (vault_id, wrapped_key, manifest) VALUES (?1, ?2, ?3)
         ON CONFLICT (vault_id) DO UPDATE SET wrapped_key = excluded.wrapped_key, manifest = excluded.manifest",
        params![vault.0, wrapped_key.to_cbor(), manifest.to_cbor()],
    )?)?;
    one_row(connection.execute(
        "INSERT INTO manifest_floors (vault_id, min_suite, argon2, device_id) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT (vault_id) DO UPDATE SET min_suite = excluded.min_suite, argon2 = excluded.argon2,
         device_id = excluded.device_id",
        params![
            vault.0,
            to_sql(history.min_suite())?,
            history.argon2().name(),
            history.latest().ok_or(VaultError::InvalidField)?.0
        ],
    )?)?;
    connection.execute(
        "DELETE FROM manifest_counters WHERE vault_id = ?1",
        [vault.0],
    )?;
    for (device, (counter, body)) in history.devices() {
        one_row(connection.execute(
            "INSERT INTO manifest_counters (vault_id, device_id, counter, body) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (vault_id, device_id) DO UPDATE SET counter = excluded.counter, body = excluded.body",
            params![vault.0, device.0, to_sql(*counter)?, body],
        )?)?;
    }
    Ok(())
}

pub(crate) fn delete_vault(
    connection: &Connection,
    vault: VaultId,
    known_records: usize,
) -> Result<(), VaultError> {
    let stored: i64 = connection.query_row(
        "SELECT COUNT(*) FROM records WHERE vault_id = ?1",
        [vault.0],
        |row| row.get(0),
    )?;
    if usize::try_from(stored).ok() != Some(known_records) {
        return Err(VaultError::Stale);
    }
    for table in ["records", "manifest_counters", "manifest_floors", "vaults"] {
        connection.execute(
            &format!("DELETE FROM {table} WHERE vault_id = ?1"),
            [vault.0],
        )?;
    }
    Ok(())
}

pub(crate) struct VaultRow {
    pub(crate) vault: VaultId,
    pub(crate) wrapped_key: WrappedKey,
    pub(crate) manifest: SignedManifest,
    pub(crate) history: ManifestHistory,
}

pub(crate) fn vaults(connection: &Connection) -> Result<Vec<VaultRow>, VaultError> {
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
    let mut counters = connection
        .prepare("SELECT device_id, counter, body FROM manifest_counters WHERE vault_id = ?1")?;
    rows.into_iter()
        .map(
            |(vault, wrapped_key, manifest, min_suite, argon2, latest)| {
                let vault = VaultId(id(&vault)?);
                let mut history = ManifestHistory::new(
                    from_sql(min_suite)?,
                    Argon2Profile::from_name(&argon2).ok_or(VaultError::InvalidField)?,
                );
                history.restore_latest(DeviceId(id(&latest)?));
                for counter in counters.query_map([vault.0], |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                    ))
                })? {
                    let (device, counter, body) = counter?;
                    history.restore_counter(DeviceId(id(&device)?), from_sql(counter)?, body);
                }
                Ok(VaultRow {
                    vault,
                    wrapped_key: WrappedKey::from_cbor(&wrapped_key)?,
                    manifest: SignedManifest::from_cbor(&manifest)?,
                    history,
                })
            },
        )
        .collect()
}

pub(crate) struct RecordRow {
    pub(crate) vault: VaultId,
    pub(crate) item: ItemId,
    pub(crate) version: u64,
    pub(crate) wrapped_key: WrappedKey,
    pub(crate) envelope: Envelope,
}

pub(crate) fn records(connection: &Connection) -> Result<Vec<RecordRow>, VaultError> {
    let mut statement = connection.prepare(
        "SELECT vault_id, item_id, version, wrapped_key, envelope FROM records ORDER BY vault_id, item_id",
    )?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, Vec<u8>>(3)?,
                row.get::<_, Vec<u8>>(4)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    rows.into_iter()
        .map(|(vault, item, version, wrapped_key, envelope)| {
            Ok(RecordRow {
                vault: VaultId(id(&vault)?),
                item: ItemId(id(&item)?),
                version: from_sql(version)?,
                wrapped_key: WrappedKey::from_cbor(&wrapped_key)?,
                envelope: Envelope::from_cbor(&envelope)?,
            })
        })
        .collect()
}

pub(crate) struct RecordKeys<'a> {
    pub(crate) vault_key: &'a SymmetricKey,
    pub(crate) item_key: &'a SymmetricKey,
    pub(crate) kid: KeyId,
}

pub(crate) fn put_record(
    connection: &Connection,
    context: &RecordContext,
    keys: &RecordKeys,
    plaintext: &[u8],
) -> Result<(), VaultError> {
    let envelope = Envelope::seal(
        &keys.item_key.derive(Purpose::Item),
        keys.kid,
        context,
        plaintext,
    )?;
    let wrapped_key = WrappedKey::wrap(
        &keys.vault_key.derive(Purpose::KeyWrap),
        &WrapContext::ItemKey {
            vault: context.vault_id,
            item: context.item_id,
            kid: keys.kid,
        },
        keys.item_key,
    )?;
    one_row(connection.execute(
        "INSERT INTO records (vault_id, item_id, version, wrapped_key, envelope) VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT (vault_id, item_id) DO UPDATE SET version = excluded.version,
         wrapped_key = excluded.wrapped_key, envelope = excluded.envelope",
        params![
            context.vault_id.0,
            context.item_id.0,
            to_sql(context.item_version)?,
            wrapped_key.to_cbor(),
            envelope.to_cbor()
        ],
    )?)
}

pub(crate) fn delete_record(
    connection: &Connection,
    vault: VaultId,
    item: ItemId,
) -> Result<(), VaultError> {
    one_row(connection.execute(
        "DELETE FROM records WHERE vault_id = ?1 AND item_id = ?2",
        params![vault.0, item.0],
    )?)
}

pub(crate) fn open_record(
    row: &RecordRow,
    vault_key: &SymmetricKey,
    min_suite: u64,
) -> Result<(SymmetricKey, astra_crypto::Plaintext), VaultError> {
    if row.envelope.suite().id() < min_suite {
        return Err(VaultError::Downgrade);
    }
    let kid = *row.envelope.kid();
    let item_key = row.wrapped_key.unwrap(
        &vault_key.derive(Purpose::KeyWrap),
        &WrapContext::ItemKey {
            vault: row.vault,
            item: row.item,
            kid,
        },
    )?;
    let plaintext = row.envelope.open(
        &item_key.derive(Purpose::Item),
        &RecordContext {
            vault_id: row.vault,
            item_id: row.item,
            item_version: row.version,
        },
    )?;
    Ok((item_key, plaintext))
}

fn id(bytes: &[u8]) -> Result<[u8; ID_LEN], VaultError> {
    bytes.try_into().map_err(|_| VaultError::InvalidField)
}

fn to_sql(value: u64) -> Result<i64, VaultError> {
    i64::try_from(value).map_err(|_| VaultError::InvalidField)
}

fn from_sql(value: i64) -> Result<u64, VaultError> {
    u64::try_from(value).map_err(|_| VaultError::InvalidField)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_connection_turns_secure_delete_on_and_checks_the_schema_version() {
        let directory = std::env::temp_dir().join(format!(
            "astra-db-{}",
            hex::encode(astra_crypto::random_bytes::<8>().unwrap())
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("vault.sqlite");
        let (created, file) = create(&path).unwrap();
        file.keep();
        for connection in [created, open(&path).unwrap()] {
            for (pragma, expected) in [
                ("secure_delete", 1),
                ("cell_size_check", 1),
                ("mmap_size", 0),
                ("trusted_schema", 0),
                ("recursive_triggers", 0),
                ("foreign_keys", 0),
            ] {
                let actual: i64 = connection
                    .pragma_query_value(None, pragma, |row| row.get(0))
                    .unwrap();
                assert_eq!(actual, expected, "{pragma}");
            }
            assert_eq!(journal_mode(&connection).unwrap(), JOURNAL_MODE);
        }
        assert_eq!(create(&path).err(), Some(VaultError::AlreadyExists));
        open(&path)
            .unwrap()
            .pragma_update(None, "user_version", 2)
            .unwrap();
        assert_eq!(open(&path).err(), Some(VaultError::UnsupportedVersion));
        std::fs::remove_dir_all(&directory).unwrap();
    }
}

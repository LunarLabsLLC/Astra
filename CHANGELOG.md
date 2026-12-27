# Changelog

All notable changes to this project are documented here. The format follows [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-27

### Breaking Changes

- **core:** AddOutcome carries Existing instead of ItemId,
move_entry_to_vault takes a folder, RestoreReport is no longer Copy and
weak passwords are refused where a password is set.

* feat(ffi)!: expose restore previews, the keychain level and new calls

- preview_restore opens the backup outside the session lock and returns
  a ticket with a names-only summary; apply_restore takes the ticket.
  The planned changes stay in the session, a newer preview replaces the
  ticket, and lock or any later change makes it unusable. The one-shot
  restore_backup is removed so nothing is restored without a preview.
- set_master_password needs a verified credential, like export.
- next_code, delete_forever_selection, password_strength and a target
  folder on move_entry_to_vault.
- New errors: Damaged, PasswordTooWeak, NoPendingRestore and
  RestoreOutdated.
- ProtectionLevel gains Keychain for Apple devices without a Secure
  Enclave. It is not treated as hardware, so it cannot confirm export,
  Recovery Key replacement or a new master password.
- astra-ffi also builds as a staticlib for iOS.
- **core:** VaultStore::create_backup and AstraStore.createBackup
take an optional credential; a password backup without one fails with
CredentialRequired (CredentialTooWeak over the FFI).

* security(vault): verify the sqlite schema on every open

Triggers planted in the store file ran inside the core's own writes and
could silently undo Delete forever and Recovery Key replacement.

Every connection now turns on SQLITE_DBCONFIG_DEFENSIVE, turns off
triggers, views, trusted schema and foreign keys, and reads back
secure_delete, trusted_schema, recursive_triggers and foreign_keys.
Opening a store compares every sqlite_schema row (type, name, table and
SQL text, which covers columns, indices and STRICT) with the schema the
core creates, and refuses any difference as Tampered.

* security(vault): refuse stale sessions on every write

The stale-session guard compared only the signer chain slot, and entry
writes and HOTP counter advances never change it. A second session
could delete an entry another session had just added, and two sessions
could advance one counter to the same value and show the same code.

Every write transaction now reseals the chain with the next generation,
so the chain slot read inside the IMMEDIATE transaction changes with
every committed write and any session that missed one gets Stale.
Deleting a vault also counts its stored rows inside the transaction and
refuses rows the session never loaded. Unlock reads the chain, vaults
and records inside one read transaction, so it never sees a write half
applied.

* security(vault)!: seal the user key and device identity in one slot

A device unlock opened the User Key slot and the device identity slot
with two platform operations, so an Android per-use CryptoObject key or
a Secure Enclave key without a shared context prompted twice.

The device slot is now version 2 of {v, blob, kind}. Its blob wraps the
User Key and the device signing seed together under a new device-slot
context, so one platform operation (one unwrap or one agreement) opens
both. The identity stays bound to the device key and never goes under
the User Key. The identity slot keeps only the device id, which a
password or Recovery Key session needs to keep the enrolled signer.
Create and enrolment make one wrap and one round-trip check.

A store with the version 1 pair of slots is migrated on its next device
unlock, inside one write transaction. A failed migration leaves the
store as it was and the unlock still succeeds.
- **core:** The store schema moves to version 2. The vault manifest
format, the signer chain slot and the manifest tables are gone. A store
that is read-only cannot be migrated and no longer opens until it is
writable. A changed identity slot is now refused by every unlock method.

* test(core): add shared vectors for registry entries and vault commits

Registry entries, vault commits and the record-set digest get vectors with
valid chains and the refusals each one must produce. SHA-256 and Ed25519
values were checked with the Python cryptography package. Key-wrap vectors
gain the account-state and account-keyring contexts.

* fix(core): describe registry and commit failures in error messages

* docs: note the account registry and vault commits in the status

* fix(core): let a restore reuse the id of a deleted vault

Restores keep the vault ids found in the backup, so the registry no longer
refuses a vault-add for an id that an earlier vault-delete retired.

* fix(core): report forged registry and commit signatures as tampered

A signature that fails on a registry entry or a vault commit now surfaces as
Tampered rather than Damaged. Tests pin the exact error for restored old
slots and for a commit with a flipped signature byte.
- **core:** Replace-device entries carry a final map. Schema v2
stores whose registry holds a replace-device without one no longer open.

* security(core): verify every commit past the verified pin

verify_chain takes the last pin the client verified itself and checks
the signature and the registry signer of every commit from that pin to
the head, not only the head. Local unlock passes the account state pin
for both ends, so it still checks the chain links, counters and floors
of the whole log and the signer of the pinned head.

* security(core): keep fallback enrolment to this store's own device

A Recovery Key or password unlock retired every active device except the
identity and itself, which would retire other machines' devices once the
registry syncs. The sealed account state now records the fallback device
this store enrolled, and the next fallback enrolment retires only that
one. A fallback unlock that cannot enrol, such as at the device cap, now
opens read-only and refuses writes instead of refusing the unlock.

* security(core): accept self-enrolment only on a local registry

The registry now keeps the server kind its genesis named, and the
self-signed add-device allowance (password-credential, and recovery on
stores whose registry has no Recovery Key) checks it in the one place
core change 6 will delete. A registry that syncs refuses those entries.

* security(core): refuse retired vault ids and restore into new ids

The registry keeps every deleted vault id and refuses a vault-add that
names one. A restore no longer reuses a backup's vault id unless that
vault is live in this store: it targets an id derived from the account
and the backup vault id under astra/v1/restored-vault, skipping retired
ids, so restoring the same backup twice still merges.

* security(core): check the recovery sealing key against the Recovery Key

A Recovery Key unlock now carries the Recovery Key's sealing public key
and refuses a store whose keyring or recovery-public slot names another
one. The check runs after a v1 migration too, inside the migrating
transaction, so a v1 store with a planted recovery-public slot is
refused and left unchanged.

* security(core): guard recovery copies and re-keys on a confirmed key

Adds the check the re-key and recovery-copy upload paths will call: it
refuses with RecoveryKeyUnconfirmed while a Recovery Key is pending, or
after it was skipped or never marked as shown, using the UK-sealed and
digest-bound displayed and pending slots. Nothing calls it yet; its
dead_code expectation makes clippy -D warnings fail once a caller lands,
so the attribute goes with the first caller.

* test(spec): rebuild shared vectors with an independent CBOR encoder

spec/tools/check_vectors.py has its own RFC 8949 deterministic encoder
and decoder, using only the Python standard library. It rebuilds every
registry entry, both commits, the record-set preimage and every
key-wrap aad from field values, takes signatures and ciphertexts as
opaque bytes, and fails on any byte that differs from the vectors. CI
runs it in the verify job. A WireFields declaration order that is not
canonical passes the Rust suite but fails this check.

* security(core): take the registry server kind from its genesis entry

The genesis entry kind now carries the server it names, and the registry
copies it from the verified genesis instead of assuming local. The
self-enrolment gate therefore follows what the genesis says: a genesis
that names another server, once the wire accepts one, closes it.

* fix(core): record a fallback device only for unenrolled sessions

A device-protected store recorded its identity device as the fallback
on create, which only the identity filter kept harmless. The fallback
record is now written only while the session needs enrolment.

* security(core): open read-only only when the device cap stops enrolment

Any fallback enrolment error used to open the store read-only, which
let a Recovery Key unlock succeed against a registry naming another
recovery signer. Only TooLarge, the device cap, opens read-only now;
every other enrolment error refuses the unlock as before.

* security(core): check the recovery signer on a Recovery Key unlock

On a Recovery Key unlock, check_recovery now also refuses a registry
whose recovery entry names another recovery id or signing key than the
Recovery Key typed, so a swapped set-recovery is reported as Tampered
before any enrolment is attempted.

* fix(core): keep the server a decoded genesis entry names

The decoder set the genesis server to the local constant instead of
copying the wire value, so the registry did not read the kind from the
entry as 33d9679 described. It copies the wire value now. The genesis
arm still refuses every kind but local, so the value is local today.

* security(core): key restored vault ids with a User Key subkey

Restored vault ids were a SHA-256 of the account id and the backup's
vault id, which takes no secret, so anyone who knows both could predict
them. They are now the first 16 bytes of HMAC-SHA-256 under the new
User Key subkey astra/v1/restored-vault over [backup vault id, attempt],
still skipping retired ids, so restoring the same backup twice still
merges.

astra-crypto gains Purpose::RestoredVault and SubKey::mac, which refuses
every other purpose. hmac 0.13.0 was already in the tree through hkdf.
New vectors: the subkey in hkdf-subkeys.json and restored-vault.json;
the Python checker now rebuilds every HKDF subkey and the restored ids
with the standard library.

* security(core): refuse a restore that targets an organisation vault

A backup vault whose target id named an existing organisation vault
was skipped without a word. The preview and the restore now refuse the
whole backup with OrganisationVault instead.

* build(deps): record the direct hmac edge in the fuzz and desktop locks

astra-crypto now depends on hmac directly, so the fuzz and desktop
lockfiles list it under astra-crypto. No new crate or version.
- **core:** Registry entries are version 2, the device slot is
version 3 and password-only stores gain a password-identity slot. A
password unlock no longer enrols a keystore store.

* fix(core): keep a password store read-only when its upgrade fails

A failed upgrade left the session enrolled through the pending version 1
enrolment, so a later write could close the version 1 prefix without
sealing the identity under the password. The session now opens read-only,
nothing is written, and the next unlock retries the upgrade.

* build(deps): bump curve25519-dalek to 5.1.0

RUSTSEC-2026-0620 covers the AVX-512 backend of 5.0.0. Astra does not
enable that backend, but cargo-deny refuses the locked version.

* fix(core)!: seal the identity under every credential and drop schema 1

Review fixes for the device identity change.

- A master password now seals this device's identity on keystore stores
  too, so a password unlock with the keyring item lost re-enrols the
  computer. Password unlocks always use the password identity, and every
  write that changes the identity rewrites or deletes every seal.
- The device slot is a bound slot, so a planted or removed one is
  reported as Tampered.
- The schema 1 migration and its legacy slot formats are removed. The
  version 2 to 3 upgrade re-signs every vault commit so each pins the
  version 2 registry head, and a failed upgrade opens read-only.
- add-device may take the active set to 51 only when the next entry
  retires a device, so rotating at the cap works. via must match the
  signer, and the password identity aad has its own label.
- The desktop seals the password identity on keyring unlocks and makes no
  keyring item for a session that cannot enrol.
- **core:** VaultStore::set_master_password takes an optional
device key.

* feat(core)!: seal the recovery copy of the User Key with HPKE

The recovery slot is now an HPKE base-mode seal of the User Key to the
Recovery Sealing Key, with info astra/v1/recovery-blob and AAD
{epoch, account, recovery_id} (ADR 0003 core change 4, Q1). A device can
therefore re-seal a new User Key without the Recovery Key being typed.
The slot carries its account and epoch, and unlock refuses a slot that
names another account or epoch than the signed registry.

Stores made earlier keep their symmetric recovery slot readable until
the next Recovery Key replacement or key rotation rewrites it. The copy
stays local; nothing is uploaded.
- **core:** Registry entries are version 3 and the account state is
version 3. Stores written by earlier builds, including TestFlight 0.1.0,
no longer open. Version 1 registry entries and their fixtures are
removed.

* test(fuzz): seed the registry decoder with version 3 entries

* fix(core): refuse a keyring entry that swaps the account keys at ingest

A keyring entry at the current epoch whose UEK or ASK differs from the
last epoch entry, or that does not open, is now refused before it is
stored. Before, it was stored and every later unlock failed.

* fix(core): close the PR #18 review findings that belong in C1

Refuse a foreign set-recovery before it is stored so one device cannot
brick the others. Verify commit signatures before classifying beyond-
final drops, check retirement pins after signature verification with a
distinct error, and end the enrolment window on wall-clock time too.
- **core:** Stamp each vault change with an hlc in commit v3 (#23)
- **vault:** Add the field merge and encrypted outbox (#24)
- **vault:** Authenticate backups with a recovery-key hmac (#25)
- **sync:** Pairing requires v2 clients and the Scala-Cloud commit-reveal capability.

* fix(desktop): leave rate limit headroom during pairing

Poll the challenge at the existing mailbox interval to leave room
for the info and reveal requests.

* fix(sync): harden commit-reveal retries, bounds, and binding tests

Retry transient reveal POST failures without re-reading the consumed
challenge mailbox, end poisoned scans on commitment mismatch, accept
1 to 256 byte challenge blobs in pairing verification, export
PairingRevealRequest, and update Kotlin and Scala-Cloud FFI tests.

* fix(pairing): fix iOS compile error and desktop commit-reveal e2e

### Security

- **vault:** Bind the sync outbox to the sealed account state (#91)
- **ffi:** Require a hardware credential to approve a pairing (#93)
- **sync:** Verify paged vault history as each page arrives (#94)
- **ffi:** Keep a rotation until a signed head shows it did not land (#95)
- **vault:** Replace recovery key when revoking a device (#99)
- **deps:** Update zbus to 6.9.0 (#172)

### Features

- **brand:** Add the polaris app icon and brand marks
- **core:** Add the otp, crypto and vault core foundation (#1)
- **vault:** Add the encrypted local vault store and backups (#3)
- **ffi:** Add the uniffi boundary for swift and kotlin (#4)
- **desktop:** Add the first slice of the Linux desktop app (#11)
- **desktop:** Add the row menu, Trash, folders and password reset (#12)
- **ios:** Add the first slice of the iphone app (#16)
- **core:** Bind revocation and recovery replacement to an epoch (#19)
- **core:** Pin a sync server with a signed registry entry (#20)
- **core:** Refuse a rolled-back vault with a freshness anchor (#21)
- **sync:** Add sync wire crate and shared vectors (#27)
- **sync:** Add M1 sync engine, pairing, and desktop and iOS clients (#28)
- **clients:** Make turning on sync one-tap with optional invite token (#30)
- **vault:** Lower master password minimum length to 8 characters (#31)
- **sync:** Sign up and link vaults with Scala Cloud on iOS (#32)
- **import:** Import 2FA accounts from Bitwarden and Proton exports (#33)
- **ios:** Add import flow for Proton, Bitwarden and Authy (#35)
- **ios:** Import progress, track bar countdown and service logos (#36)
- **ios:** Restore code details and explain sync limits (#50)
- **desktop:** Sign in and link Scala Cloud accounts on Linux (#52)
- **sync:** Revoke synced devices and rotate keys across devices (#60)
- **desktop:** Manage and revoke synced devices on Linux (#61)
- **sync:** Encrypt device labels and rotate synced keys via the server (#63)
- **ios:** List, revoke and resume synced devices (#62)
- **android:** Add the Android app (#65)
- **branding:** Add store screenshots, feature graphic and showcase page (#92)
- **vault:** Read per-field folder clocks (#119)
- **sync:** Add sync account deletion and copyable account ID (#120)
- **brand:** Adopt the keyhole star across apps and store art (#164)
- **ui:** Redesign codes and vault onboarding across apps (#166)
- **crypto:** Read hybrid X-Wing sealing alongside X25519 (#168)
- **ui:** Give account labels more room and add android service icons (#169)
- **crypto:** Seal new keys with X-Wing (#170)
- **sync:** Reach the hosted service at sync.lunarlabs.dev (#175)
- **desktop:** Add the Windows app and release packages (#173)

### Bug Fixes

- **ios:** Close the gaps found before the first testflight build (#17)
- **vault:** Refuse an anchor generation this process did not publish (#22)
- **vault:** Harden backup auth verification and secret merge tests (#26)
- **clients:** Surface unsupported vault format with confirmed reset (#29)
- **sync:** Stage large uploads and page large reads (#53)
- **vault:** Resolve sync rebase merge, folder, clock and base bugs (#104)
- **core:** Resolve vault, sync, and backup state bugs (#103)
- Handle desktop vault errors and ios add validation (#107)
- **sync:** Serve reads during sync and confirm moved-head rotations (#108)
- **vault:** Merge concurrent folder edits per field (#112)
- **sync:** Keep the remote tombstone when both sides delete a folder (#116)
- **sync:** List devices on servers without labels (#122)
- **ios:** Reseal passwords on keychain-only devices (#123)
- **desktop:** Require password re-entry before showing codes (#124)
- **sync:** Wire credential replacement and rotation resume (#125)
- **sync:** Recover from lost push replies and stalled rotations (#147)
- **desktop:** Confirm the recovery key left by a revocation (#149)
- **sync:** Unblock skipped recovery keys and synced forgot-password (#150)
- **vault:** Keep anchored vaults openable after a lost stamp write (#151)
- **apps:** Explain held changes and fix the keyring retry (#155)
- **desktop:** Fix quick search loop, edit write-back and lock wording (#159)
- **sync:** Bind the pairing payload to the verified approver (#160)
- **core:** Fix plus-encoded import, backup size and anchor rollback (#161)
- **ci:** Run jobs for moved files and correct the security scope (#158)
- **ios:** Explain sync-busy and synced-vault refusals (#162)
- **sync:** Pair computers that have no master password (#174)
- **desktop:** Center pairing and fit first-run screens in small windows (#176)

### Performance

- **sync:** Store outbox items in separate rows (#115)

### Refactoring

- **ios:** Split the iPhone app into AstraKit package modules (#59)

### Documentation

- **agents:** Add astra governance and model delegation rules
- Add readme, security policy, contributing guide and roadmap
- Update project status after the core foundation
- **security:** Put the rust core in the current scope
- Update project status after the vault store
- **agents:** Allow the author tag on kotlin and java classes
- Update project status after the ffi layer and apple spike
- Update project status after phase 2
- **roadmap:** State what phase 2 still lacks
- **roadmap:** Mark phase 2 done after the first signed build
- Update project status after the first desktop slice
- **agents:** Run all delegated work on opus at medium effort
- **roadmap:** Record shipped iOS, desktop, sync and import work (#51)
- **license:** Adopt the LunarLabs Open Source License 1.0 (#171)

### Build

- **cargo:** Merge core, desktop and fuzz into one workspace (#152)

### CI

- **release:** Add a signed test build with SBOMs (#9)
- Skip core and desktop jobs a pull request cannot affect (#54)
- **shipyard:** Mirror the github ci pipeline on shipyard (#66)
- **shipyard:** Declare the github token secret on jobs that use it (#90)
- Gate releases by hand and move fuzzing and test build to shipyard (#148)
- **shipyard:** Narrow app jobs on pull requests and split the ios cache (#153)
- **shipyard:** Open a nightly pull request for advisory fixes (#156)
- **pipeline:** Cancel runs superseded by a newer push (#167)

### Tests

- **vault:** Gate a unix-only permission test (#109)

### Chores

- **tooling:** Apply the scala engineering standard toolkit
- **spike:** Linux desktop feasibility for tauri 2 (#2)
- **spike:** Apple keystore feasibility (#5)
- **spike:** Android keystore feasibility (#7)
- **android:** Bump versionCode to 2 for 0.1.0 tester build (#101)
- **android:** Bump versionCode to 3 for tester build
- **android:** Bump versionCode to 4 for tester build (#121)
- **android:** Bump versionCode to 5 for tester build (#157)
- **android:** Bump versionCode to 6 for tester build (#163)
- **android:** Bump versionCode to 7 for tester build (#165)


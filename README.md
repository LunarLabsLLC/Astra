<img src="assets/icon.svg" width="64" height="64" alt="">

# Astra

Your identity. Without boundaries.

Astra will be a privacy-first authenticator by Scala Studios. It will generate one-time codes, move accounts in and out through documented import and export, sync between devices without letting the sync service read their contents, and offer an open sign-in approval flow with number matching. It will work fully with no account, no network and no Scala Studios service.

> [!IMPORTANT]
> **Status: phase 2 complete. Phase 3 is in progress: the first Linux desktop slice is on main, unpackaged and unreleased, and iOS, Android, macOS and Windows apps are not started. Phase 4 core work is in progress: the account registry, vault commits and User Key rotation are done; there is no sync and no server.** The Rust core in [`core/`](core) has one-time codes (HOTP and TOTP, checked against the RFC test vectors), `otpauth://` parsing, a wrapper around the encryption primitives, the vault record envelope and an encrypted local vault store with backups and restore. The store keeps a local account registry and signed, hash-chained vault commits that cover every record, and checks them at unlock. It can rotate every key it holds to a new User Key epoch, and the rotation finishes or rolls back as a whole if it is interrupted. The UniFFI binding layer for Swift and Kotlin is in [`core/crates/astra-ffi`](core/crates/astra-ffi), with a Kotlin JVM test in CI. An internal security review of the core was done and its blocking findings were fixed. That review is not an independent audit. The first slice of the Linux desktop app is in [`apps/desktop`](apps/desktop) (Tauri 2): vault creation, unlock with the Secret Service keyring or a master password, lock, codes, search, copy with clipboard clearing, add, edit, Trash and restore, quick search and the tray. It is not packaged or released. There is no Apple or Android app, no sync and no release. Three spikes passed their gates: a [Linux desktop spike](spikes/linux-desktop) (Tauri 2 kept), an [Apple keystore spike](spikes/apple-keystore), where Secure Enclave key agreement works with the core on macOS, and an [Android keystore spike](spikes/android-keystore), where a Keystore key works through the generated Kotlin bindings on an Android 15 emulator. The Windows spike is deferred until a Windows machine is available. All three are spikes, not product code, and their manual checks are still open. Apple: a Touch ID or iPhone run for the prompt count per unlock, the prompt after a biometric enrolment change, and the recommended key configuration on an unlocked device with a person present. Linux: a real KDE global-shortcut key press, the ksecretd round trip, and Orca speech. Android: a real device run, since the emulator has no TEE or StrongBox, and Android 9 and 10, which were not run. Every other feature on this page is a plan. Nothing here is audited, and no key protection is claimed until code, tests and a report prove it.

## Planned platforms

iOS, iPadOS, macOS, Android, Windows and Linux. The first release scope is proposed as iOS, Android and Linux with local use, backup, recovery and sync (phases 2 to 4 in the [roadmap](ROADMAP.md)). macOS, Windows, approvals, passkeys and Halo integration come later. The scope is not approved.

## Principles

- **Works without any account.** The plan is that adding, generating, backing up and exporting codes needs no account, no network and no Scala Studios service.
- **Halo is optional.** Halo integration adds features and removes none. Every core feature has to pass with Halo absent.
- **Zero-knowledge sync.** Sync and self-hosted servers are planned to hold only encrypted data and public keys, never seeds or vault keys.
- **Honest claims.** Astra will not say "audited", "hardware-backed" or "end-to-end encrypted" until code, tests and a published report support it.
- **Open and portable.** Formats and protocols are planned to be documented so people can leave.
- **No telemetry.** The plan is that secrets and vault data never reach logs, analytics or crash reports.

## Documentation

The design documents live in `docs/`. That folder is currently kept local and is not pushed to the repository, so the links below work only in a checkout that has it.

- [docs/README.md](docs/README.md): index of every document and its status
- [Product requirements](docs/product/prd.md)
- [Architecture overview](docs/architecture/overview.md)
- [Threat model](docs/security/threat-model.md)
- [ADR 0001: technology stack](docs/adr/0001-technology-stack.md) (Accepted)
- [ADR 0002: cryptography](docs/adr/0002-cryptography.md) (Accepted)

In the repository:

- [ROADMAP.md](ROADMAP.md): phases and decisions waiting for approval
- [SECURITY.md](SECURITY.md): how to report a vulnerability
- [CONTRIBUTING.md](CONTRIBUTING.md): conventions for changes

## License

Private and proprietary. Copyright Scala Studios. No license is granted to use, copy or distribute this code. A license will be chosen if that changes.

Astra is developed, published and copyrighted by Scala Studios.

<img src="assets/icon.svg" width="64" height="64" alt="">

# Astra

Your identity. Without boundaries.

Astra is an open source authenticator by LunarLabs LLC for iPhone, Android and Linux. It keeps your one-time codes in an encrypted vault on your device and works without an account.

<p>
  <img src="branding/store/screens/ios/codes.png" width="200" alt="Codes list on iPhone">
  <img src="branding/store/screens/ios/detail.png" width="200" alt="Account details on iPhone">
  <img src="branding/store/screens/android/codes.png" width="200" alt="Codes list on Android">
  <img src="branding/store/screens/android/import.png" width="200" alt="Import on Android">
</p>

> [!IMPORTANT]
> Astra is in early development. There is no public release, and no independent security audit has taken place. The apps cannot export or restore a backup yet, so do not rely on Astra as your only copy of an account.

## What works today

| | iPhone | Android | Linux |
| --- | --- | --- | --- |
| One-time codes (TOTP and HOTP) | Yes | Yes | Yes |
| Encrypted vault with device key, master password and Recovery Key | Yes | Yes | Yes |
| Add by QR scan | Yes | Yes | No |
| Import from Bitwarden, Proton Authenticator and Proton Pass | Yes | Yes | No |
| Sync between devices | Testers only | Testers only | Testers only |
| Backup and restore | No | No | No |
| How to get it | Internal TestFlight | Internal Google Play test | Build from source |

The core already supports encrypted backup and restore, but no app offers it yet. macOS and Windows apps are planned and not started.

## Security

- Vault contents are encrypted on your device with XChaCha20-Poly1305. The sync server stores encrypted records.
- Keys shared between your devices are sealed with X-Wing, which combines X25519 with the post-quantum ML-KEM-768.
- Astra uses existing cryptography libraries and does not implement its own primitives.

## How it is built

All three apps share the Rust core in [`core/`](core). It handles codes, encryption, the vault, import and the sync client. Swift and Kotlin call it through the bindings in [`core/crates/astra-ffi`](core/crates/astra-ffi).

- [`spec/`](spec): test vectors for the file formats and the sync protocol
- [`spikes/`](spikes): early experiments that tested platform keystores, not product code
- [`branding/`](branding) and [`assets/`](assets): logo, icons and store images

The sync server is not in this repository.

## Build

You need Rust through [rustup](https://rustup.rs). `rust-toolchain.toml` pins the version.

Core and its tests:

```sh
cd core
cargo test --locked
```

Linux app, on Debian or Ubuntu:

```sh
sudo apt-get install libwebkit2gtk-4.1-dev libayatana-appindicator3-dev librsvg2-dev
cd apps/desktop/src-tauri
cargo run --release --locked
```

The [iPhone](apps/ios/README.md) and [Android](apps/android/README.md) apps have their own build steps.

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) first. Plans are in [ROADMAP.md](ROADMAP.md). To report a vulnerability, follow [SECURITY.md](SECURITY.md) and do not open a public issue.

## License

Astra is licensed under the [LunarLabs Open Source License 1.0](LICENSE). Copyright © 2026 LunarLabs LLC.

Third-party fonts, icons and libraries keep their own licenses. The Astra and LunarLabs names and logos are not covered by the license.

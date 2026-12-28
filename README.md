<h1 align="center"><img src="assets/brand/banner/astra-banner.png" alt="Astra: your identity, without boundaries" width="100%"></h1>

<p align="center">
  An open-source two-factor authenticator for iPhone, Android, Linux and Windows.
</p>

<p align="center">
  <a href="#status"><img src="https://img.shields.io/badge/status-early%20development-1f8fff?style=flat&amp;labelColor=0a1633" alt="Status: early development"></a>
  <a href="https://github.com/LunarLabsLLC/Astra/releases/latest"><img src="https://img.shields.io/github/v/release/LunarLabsLLC/Astra?style=flat&amp;label=release&amp;labelColor=0a1633&amp;color=1f8fff" alt="Latest release"></a>
  <a href="https://aur.archlinux.org/packages/astra-authenticator-git"><img src="https://img.shields.io/badge/AUR-astra--authenticator--git-1f8fff?style=flat&amp;labelColor=0a1633" alt="AUR package: astra-authenticator-git"></a>
  <a href="#apps"><img src="https://img.shields.io/badge/apps-iPhone%20%C2%B7%20Android%20%C2%B7%20Linux%20%C2%B7%20Windows-57534d?style=flat&amp;labelColor=0a1633" alt="Apps: iPhone, Android, Linux and Windows"></a>
  <a href="rust-toolchain.toml"><img src="https://img.shields.io/badge/core-Rust-57534d?style=flat&amp;labelColor=0a1633" alt="Core written in Rust"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-LOSL--1.0-57534d?style=flat&amp;labelColor=0a1633" alt="LOSL 1.0 license"></a>
</p>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#why-astra">Why Astra</a> ·
  <a href="#apps">Apps</a> ·
  <a href="#screenshots">Screenshots</a> ·
  <a href="#security">Security</a> ·
  <a href="#build-from-source">Build</a> ·
  <a href="ROADMAP.md">Roadmap</a> ·
  <a href="#contributing">Contributing</a>
</p>

Astra keeps the one-time codes you use to sign in inside an encrypted vault on your device. It works offline and without an account. If you want the same codes on more than one device, sync is optional and end-to-end encrypted.

<table>
  <tr>
    <td width="33%"><img src="branding/store/output/app-store/01-codes-1320x2868.png" alt="The Codes list on iPhone with each account's code and countdown"></td>
    <td width="33%"><img src="branding/store/output/app-store/04-detail-1320x2868.png" alt="A GitHub account on iPhone with its current code, vault and folder"></td>
    <td width="33%"><img src="branding/store/output/app-store/06-sync-1320x2868.png" alt="The Sync screen on iPhone with the list of paired devices"></td>
  </tr>
</table>

## Status

> [!IMPORTANT]
> Astra is in early development. The 0.x releases are for trying it out, and no independent security audit has taken place. The apps cannot export or restore a backup yet, so do not rely on Astra as your only copy of an account.

The Linux and Windows apps can be downloaded, and Arch Linux users can install Astra from the AUR. The iPhone and Android apps are with internal testers.

## Install

### Arch Linux

Astra is on the AUR as [`astra-authenticator-git`](https://aur.archlinux.org/packages/astra-authenticator-git):

```sh
yay -S astra-authenticator-git
```

Or without an AUR helper:

```sh
git clone https://aur.archlinux.org/astra-authenticator-git.git
cd astra-authenticator-git
makepkg -si
```

The package builds the latest code from `main`, so it can be newer than the latest release. To update, run `yay -S astra-authenticator-git` again, or `git pull` and `makepkg -si` in that folder, then quit Astra from its tray menu and open it again.

### Windows and other Linux systems

Get the file for your system from the [latest release](https://github.com/LunarLabsLLC/Astra/releases/latest). All builds are for 64-bit Intel and AMD computers.

| System | File | Install |
| --- | --- | --- |
| Windows 11 | `Astra_*_x64-setup.exe` | Open it |
| Any Linux | `Astra_*_amd64.AppImage` | `chmod +x Astra_*.AppImage`, then open it |
| Debian, Ubuntu | `Astra_*_amd64.deb` | `sudo apt install ./Astra_*_amd64.deb` |
| Fedora | `Astra-*.x86_64.rpm` | `sudo dnf install ./Astra-*.x86_64.rpm` |

The Windows installer is not code-signed yet, so Windows may show "Windows protected your PC". Check the download first with the steps in [SECURITY.md](SECURITY.md#verifying-releases), then choose **More info** and **Run anyway**.

Astra does not update itself yet. To update, install the newer file over the old one. Your vault stays.

## Why Astra

- **No account needed.** Create a vault and add your codes. Nothing leaves your device unless you turn on sync.
- **More than one way back in.** Unlock with your device, an optional master password, or the Recovery Key you save when you create the vault.
- **Sync the server can't read.** Your devices encrypt every record before upload. You can list your devices and revoke one.
- **Ready for post-quantum attacks.** Keys shared between your devices are sealed with X-Wing, which combines X25519 with ML-KEM-768.
- **One core for every app.** Codes, encryption, the vault and sync live in one Rust library, so each app runs the same tested code.

## Apps

| | iPhone | Android | Linux | Windows |
| --- | --- | --- | --- | --- |
| Needs | iOS 18 or later | Android 10 or later | A Secret Service keyring, such as GNOME Keyring | Windows 11 |
| Time-based and counter-based codes | Yes | Yes | Yes | Yes |
| Encrypted vault, master password and Recovery Key | Yes | Yes | Yes | Yes |
| Unlock with the device | Face ID or passcode | Fingerprint, face or screen lock | System keyring | Windows Credential Manager |
| Add with a setup key or link | Yes | Yes | Yes | Yes |
| Add by QR scan | Yes | Yes | Not yet | Not yet |
| Import from Bitwarden, Proton Authenticator and Proton Pass | Yes | Yes | Not yet | Not yet |
| Folders and favourites | Yes | Not yet | Yes | Yes |
| Tray menu and quick search | | | Yes | Yes |
| Sync between devices | Testers only | Testers only | Testers only | Testers only |
| Backup and restore | Not yet | Not yet | Not yet | Not yet |
| **How to get it** | [Build it](apps/ios/README.md) | [Build it](apps/android/README.md) | [Install](#install) | [Install](#install) |

Codes follow [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238) (TOTP) and [RFC 4226](https://www.rfc-editor.org/rfc/rfc4226) (HOTP), with SHA-1, SHA-256 or SHA-512 and 6 to 10 digits.

A macOS app is planned and not started. See the [roadmap](ROADMAP.md).

## Screenshots

The screenshots use demo accounts.

<table>
  <tr>
    <td width="33%"><img src="branding/store/output/google-play/01-codes-1080x2160.png" alt="The Codes list on Android"><br>Codes on Android</td>
    <td width="33%"><img src="branding/store/output/google-play/02-add-1080x2160.png" alt="Add an account on Android by QR code, setup key, setup link or import"><br>Add an account</td>
    <td width="33%"><img src="branding/store/output/google-play/03-import-1080x2160.png" alt="Accounts found in an export file, ready to review and import on Android"><br>Review an import</td>
  </tr>
</table>

<details>
<summary>More iPhone screenshots</summary>

<table>
  <tr>
    <td width="33%"><img src="branding/store/output/app-store/02-add-1320x2868.png" alt="The Add an account sheet on iPhone"><br>Add an account</td>
    <td width="33%"><img src="branding/store/output/app-store/03-import-1320x2868.png" alt="Importing 24 accounts on iPhone"><br>Import</td>
    <td width="33%"><img src="branding/store/output/app-store/05-locked-1320x2868.png" alt="Unlock and lock settings on iPhone"><br>Unlock and lock settings</td>
  </tr>
</table>

</details>

## Security

Astra uses existing cryptography libraries and does not implement its own primitives.

| What | How |
| --- | --- |
| Vault records | Encrypted on your device with XChaCha20-Poly1305 |
| Master password | Turned into a key with Argon2id |
| Device unlock | A key held by the iOS Keychain or Secure Enclave, the Android Keystore, the Linux system keyring, or Windows Credential Manager. On Linux and Windows, other programs running in your computer account may be able to read it, so set a master password there |
| Changes to the vault | Signed with Ed25519 and chained, so altered or missing records are detected at unlock |
| Keys shared between devices | Sealed with X-Wing (X25519 and ML-KEM-768) |

The sync server stores encrypted records. It can still see that an account exists, which devices belong to it, and when each one was added and last connected. Device names are encrypted.

Found a vulnerability? Report it privately by following [SECURITY.md](SECURITY.md). Do not open a public issue.

## How it is built

```mermaid
flowchart TD
  ios["iPhone app<br>Swift, SwiftUI"] --> ffi["astra-ffi<br>Swift and Kotlin bindings"]
  android["Android app<br>Kotlin, Jetpack Compose"] --> ffi
  desktop["Linux and Windows apps<br>Rust, Tauri 2"] --> core
  ffi --> core["Rust core<br>codes, encryption, vault, import, sync client"]
  core -. "encrypted records, optional" .-> server["Sync server<br>not in this repository"]
```

| Path | Purpose |
| --- | --- |
| [`core/`](core) | The shared Rust core: codes, cryptography, vault, import, sync client and bindings |
| [`apps/ios/`](apps/ios) | iPhone app |
| [`apps/android/`](apps/android) | Android app |
| [`apps/desktop/`](apps/desktop) | Linux and Windows app |
| [`spec/`](spec) | Test vectors for the file formats and the sync protocol |
| [`assets/`](assets), [`branding/`](branding) | Logo, icons and store images |
| [`spikes/`](spikes) | Early platform keystore experiments, not product code |

## Build from source

You need Rust through [rustup](https://rustup.rs). `rust-toolchain.toml` pins the version, and rustup installs it on first use.

```sh
git clone https://github.com/LunarLabsLLC/Astra.git
cd Astra
```

### Core

```sh
cd core
cargo test --locked
```

### Linux and Windows app

On Debian or Ubuntu, install the system libraries first:

```sh
sudo apt-get install build-essential pkg-config libwebkit2gtk-4.1-dev libayatana-appindicator3-dev librsvg2-dev
```

Windows needs the "Desktop development with C++" workload from the [Visual Studio Build Tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/). Then, on either system:

```sh
cd apps/desktop/src-tauri
cargo run --release --locked
```

### iPhone and Android apps

Each app has its own guide with the tools it needs: [iPhone](apps/ios/README.md#build) and [Android](apps/android/README.md#build).

## Contributing

Issues and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) covers setup, commit style and the code rules. Open an issue first for anything large, such as a protocol, cryptography or design change.

## License

Astra is licensed under the [LunarLabs Open Source License 1.0](LICENSE). Copyright © 2026 LunarLabs LLC.

Third-party fonts, icons and libraries keep their own licenses. The license does not cover the Astra and LunarLabs names and logos.

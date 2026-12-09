# Astra for iPhone

The first slice of the iPhone app, in SwiftUI (ADR 0001). It runs the Rust core through `astra-ffi`. Its automated tests run in the iOS Simulator. It is distributed to the internal TestFlight group only and is not released.

Bundle id `gg.scala.astra`, iOS 18 and later, iPhone only.

## What it does

- Create a vault: unlock with Face ID or with the iPhone passcode only, an optional master password (the core's weakest rating is refused), and the Recovery Key shown once as fourteen groups.
- Unlock with Face ID through a device key: a Secure Enclave P-256 agreement key on a device that has one, otherwise a 256-bit key in the Keychain (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, not synchronizable, `.userPresence` or `.devicePasscode`). The simulator always uses the Keychain key and never shows the Secure Enclave label.
- Unlock with the master password or the Recovery Key, then set this iPhone up again when the core asks for it. "Forgot your master password?" opens the vault with the Recovery Key and asks for a new master password.
- Lock when Astra leaves the screen, and after the Lock after delay without a touch. A cover hides the screen in the app switcher.
- Codes with the countdown, service logos, search, vault filter, Favourites, vaults and folders, account details, edit, move, reorder, Trash and restore, Delete forever.
- Add an account from the camera QR scanner, a pasted setup link (the system paste control) or a typed setup key, or import Proton Authenticator, Proton Pass and Bitwarden exports in one atomic commit with a progress screen.
- Copy puts the code on the clipboard for this iPhone only (`localOnly`) with a 30 second expiry.

The vault folder is excluded from device and iCloud backups and uses `NSFileProtectionComplete`.

## Build

Needs Xcode 27 and Rust through rustup with the two iOS targets:

```sh
rustup target add aarch64-apple-ios aarch64-apple-ios-sim
apps/ios/scripts/build-core.sh
open apps/ios/Astra.xcodeproj
```

`build-core.sh` builds `astra-ffi` as a static library for `aarch64-apple-ios` and `aarch64-apple-ios-sim`, wraps both in `AstraKit/Generated/AstraFFIRust.xcframework`, and generates the Swift bindings into `AstraKit/Generated/AstraFFI/AstraFFI.swift` with UniFFI's `uniffi-bindgen` from the same library. Run it again after any change in `core/`.

The bindings are generated, not committed. UniFFI checks at startup that the Swift file and the library came from the same API, so a committed file that falls behind the core fails at runtime. Generating both in one run keeps them in step. Rust is needed for the library anyway.

## Layout

The app target in `Astra.xcodeproj` is a thin shell: the `@main` entry in `Astra/App`, the asset catalog, fonts, service icon data, privacy manifest, `Info.plist` and entitlements. Everything else lives in the local Swift package `AstraKit`, one module per area. Each module depends only on the ones below it:

| Module | Holds | Depends on |
| --- | --- | --- |
| `AstraRoot` | root view, tabs, privacy cover | Onboarding, Codes, Settings, Design, Core |
| `AstraOnboarding` | create vault, Recovery Key, unlock | Design, Core, FFI |
| `AstraCodes` | codes list, rows, account details, countdown | Sync, Add, Design, Core, FFI |
| `AstraSettings` | settings, vaults, Trash, licences | Sync, Add, Design, Core, FFI |
| `AstraSync` | sync setup and pairing | Add, Design, Core, FFI |
| `AstraAdd` | add, scan, import | Design, Core, FFI |
| `AstraDesign` | tokens, type, shared components | Core, FFI |
| `AstraCore` | `AppModel`, device keys, vault data, sync transport, Scala Cloud, copy | FFI |
| `AstraFFI` | generated bindings over `AstraFFIRust.xcframework` | |

Cross-module API uses `package` access. Only what the app target touches is `public`. Resources stay in the app bundle and are read through `Bundle.main`.

## Service icons

Code rows show a service's logo when the issuer, or the custom name, matches a bundled icon exactly by name or alias, or the issuer contains a listed domain. Nothing is fetched: the glyphs, brand colours and the name and domain tables ship in `Astra/Resources/ServiceIcons/service-icons.json`, and matching runs in memory. Anything else keeps the letter avatar.

The icons come from Simple Icons, pinned in `scripts/service-icons/package.json`. `scripts/service-icons/catalog.json` lists the curated services, their domains and aliases, the brand-guideline review for each icon that links guidelines, and why the rest were left out. To regenerate after a catalog change or a pin bump:

```sh
python3 -I apps/ios/scripts/service-icons/generate.py
```

The script downloads the pinned package from npm, checks its integrity, keeps only icons with no licence entry, CC0, MIT or Apache-2.0, converts each SVG path to move, line and curve commands, and stores a brand colour per theme only where it reaches 3:1 against the row tile. A pin bump also needs the guideline review in `catalog.json` redone and its `simpleIcons` version raised, or the script stops.

## Test

```sh
apps/ios/scripts/test.sh
apps/ios/scripts/test.sh --screenshots
```

The script creates its own simulator, enrols simulated Face ID with `notifyutil`, runs the unit tests (`AstraCoreTests`, `AstraAddTests` and `AstraCodesTests` in the package, and `AstraTests`, hosted in the app for the tests that read the Keychain or the bundled resources) and the end-to-end UI test, then deletes the simulator. The UI test creates a vault, adds an account by typing its setup key, checks that a code is shown, copies it, locks by leaving the app and unlocks with a simulated Face ID match. `--screenshots` also runs the screenshot tour in light and dark and exports the images to `build/screenshots/`.

The Shipyard `ios` job runs `apps/ios/scripts/build-core.sh` and `apps/ios/scripts/test.sh` on a Mac runner for every pull request that touches `apps/ios/` or the core.

## Signing

Debug builds for the simulator are signed to run locally, with no team. The Release configuration is set up for App Store signing with team `T26SRT9YNZ`, the Apple Distribution identity and a profile named `Astra App Store`, for device builds only. Internal TestFlight builds are archived with it.

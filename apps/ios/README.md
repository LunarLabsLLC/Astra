# Astra for iPhone

The first slice of the iPhone app, in SwiftUI (ADR 0001). It runs the Rust core through `astra-ffi`. It is built and tested in the iOS Simulator only. It is not signed, not on TestFlight and not released.

Bundle id `gg.scala.astra`, iOS 18 and later, iPhone only.

## What it does

- Create a vault: unlock with Face ID or with the iPhone passcode only, an optional master password (the core's weakest rating is refused), and the Recovery Key shown once as fourteen groups.
- Unlock with Face ID through a device key: a Secure Enclave P-256 agreement key on a device that has one, otherwise a 256-bit key in the Keychain (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, not synchronizable, `.userPresence` or `.devicePasscode`). The simulator always uses the Keychain key and never shows the Secure Enclave label.
- Unlock with the master password or the Recovery Key, then set this iPhone up again when the core asks for it. "Forgot your master password?" opens the vault with the Recovery Key and asks for a new master password.
- Lock when Astra leaves the screen, and after the Lock after delay without a touch. A cover hides the screen in the app switcher.
- Codes with the countdown, search, vault filter, Favourites, vaults and folders, account details, edit, move, reorder, Trash and restore, Delete forever.
- Add an account from the camera QR scanner, a pasted setup link (the system paste control) or a typed setup key.
- Copy puts the code on the clipboard for this iPhone only (`localOnly`) with a 30 second expiry.

The vault folder is excluded from device and iCloud backups and uses `NSFileProtectionComplete`.

## Build

Needs Xcode 27 and Rust through rustup with the two iOS targets:

```sh
rustup target add aarch64-apple-ios aarch64-apple-ios-sim
apps/ios/scripts/build-core.sh
open apps/ios/Astra.xcodeproj
```

`build-core.sh` builds `astra-ffi` as a static library for `aarch64-apple-ios` and `aarch64-apple-ios-sim`, wraps both in `Generated/AstraFFI.xcframework`, and generates the Swift bindings into `Generated/AstraFFI.swift` with UniFFI's `uniffi-bindgen` from the same library. Run it again after any change in `core/`.

The bindings are generated, not committed. UniFFI checks at startup that the Swift file and the library came from the same API, so a committed file that falls behind the core fails at runtime. Generating both in one run keeps them in step. Rust is needed for the library anyway.

## Test

```sh
apps/ios/scripts/test.sh
apps/ios/scripts/test.sh --screenshots
```

The script creates its own simulator, enrols simulated Face ID with `notifyutil`, runs the unit tests (`AstraTests`, hosted in the app) and the end-to-end UI test, then deletes the simulator. The UI test creates a vault, adds an account by typing its setup key, checks that a code is shown, copies it, locks by leaving the app and unlocks with a simulated Face ID match. `--screenshots` also runs the screenshot tour in light and dark and exports the images to `build/screenshots/`.

There is no macOS runner in CI yet. Until there is, run the two commands above on a Mac before merging a change under `apps/ios/` or `core/crates/astra-ffi/`.

## Signing

Debug builds for the simulator are signed to run locally, with no team. The Release configuration is set up for App Store signing with team `T26SRT9YNZ`, the Apple Distribution identity and a profile named `Astra App Store`, for device builds only. That profile and the App ID do not exist yet.

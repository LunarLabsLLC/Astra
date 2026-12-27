# Astra for Android

The first Android app, in Kotlin with Jetpack Compose and Material 3 using the Astra tokens. It runs the Rust core through the UniFFI Kotlin bindings from `astra-ffi`. Package `gg.scala.astra`, Android 10 (API 29) and later, target API 37. It has internal test builds on Google Play and is not released.

## What it does

- Create a vault behind an Android Keystore device key: AES-256-GCM, StrongBox when the phone has it, bound to the system prompt (fingerprint or face with the screen lock as fallback, or the screen lock only on Android 11 and later). The key is time-bound for 15 seconds after the prompt, so one prompt covers the core's two to four key operations. A secure lock screen is required.
- An optional master password (the core's weakest rating is refused) and the Recovery Key, shown once with screenshots blocked.
- Unlock with the system prompt, the master password or the Recovery Key. If the device key is gone, the phone is set up again after a password or Recovery Key unlock.
- Lock when Astra leaves the screen and after one minute without a touch. Astra is hidden in Recents (blocked from screenshots below Android 13).
- Codes with the countdown, search, account details, edit, Trash, restore and Delete forever. Copy marks the clip as sensitive and tries to clear it after 30 seconds.
- Add from the camera QR scanner (CameraX and ZXing, no Google Play services), a setup key or a setup link on the clipboard, or import Proton Authenticator, Proton Pass and Bitwarden exports.
- Sync: turn on with a server address and invite token, sync now, the devices list with revoke, finishing an interrupted key update, and approving a new device by scanning its pairing code.

Not on Android yet: Scala Cloud sign-in (it needs an App Link for `portal.lunarlabs.dev`), vaults and folders, favourites, backups and restore, and a lock delay setting.

The vault lives in `noBackupFilesDir`, and Android backup and device transfer exclude everything.

## Build

The core is built with cargo-ndk for `arm64-v8a`, `armeabi-v7a` and `x86_64`. Needs the Android SDK with NDK `30.0.16248370`, Rust through rustup with the three Android targets, cargo-ndk, JDK 17 or later and Gradle 9.9.

```sh
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
apps/android/scripts/build-core.sh
cd apps/android && gradle assembleDebug testDebugUnitTest
```

`build-core.sh` writes the `.so` files, a host build of `libastra_ffi` for the unit tests and the generated Kotlin bindings to `app/build/rust/`. Gradle never runs cargo; it stops with a message if the bindings are missing. Run the script again after any change in `core/`. `ASTRA_ABIS` limits the ABIs, for example `ASTRA_ABIS=x86_64`.

## Test

`testDebugUnitTest` runs `AppModel` against the real core through the host library, with a software device key in place of the Keystore: create, unlock, lock, wrong password, a missing device key, idle lock, add, duplicates, HOTP, edit, Trash and import. CI builds the debug APK and runs these tests.

## Signing

`signingConfigs.release` reads `ASTRA_KEYSTORE`, `ASTRA_KEYSTORE_PASSWORD`, `ASTRA_KEY_ALIAS` and `ASTRA_KEY_PASSWORD`. Without `ASTRA_KEYSTORE` the release build is unsigned. No keystore is in this repo.

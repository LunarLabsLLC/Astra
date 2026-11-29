# Android keystore spike

- Date: 2026-11-28
- Machine: the Linux desktop (EndeavourOS, KVM). Emulator 37.1.11, headless (`-no-window -no-audio`), image `system-images;android-35;default;x86_64` revision 2: Android 15, `sdk_phone64_x86_64`, security patch 2024-09-05. No physical Android device was used.
- Core under test: `astra-ffi` from `main`, UniFFI 0.33.0, built for `x86_64-linux-android` with NDK r30 (`30.0.16248370`). Phases B to D ran against `79f0cfa`. After rebasing onto `53ce09e` (#6), phase A was rebuilt and run again, with identical results apart from timings. Exact versions are in [`evidence/versions.txt`](evidence/versions.txt).
- Gate from ADR 0002: the Android row of the platform key wrapping table, and the Android items in Amendment A item 5. Also design items 15 ("Use my screen lock only") and 28 ("the key is missing").

## Verdict

**ADR 0002's Android row holds, with three changes.** An AES-256-GCM Android Keystore key works as the FFI `WrappingKey` end to end through the generated Kotlin bindings, both with and without user-authentication binding. The steps were create, add, code, lock, refuse a different key, unlock, Recovery Key, and re-enrol.

The three changes:

- **An auth-bound key needs a secure lock screen.** Without one, key creation fails. Removing the lock screen deletes every auth-bound key.
- **A per-use key with a `CryptoObject` authorises exactly one `Cipher`.** Today an unlock makes 2 device-key calls, so it shows 2 prompts. Create and enrol make 4 calls, so they show 4 prompts. One prompt per unlock needs either a core change (one device-key operation per unlock, which the Apple spike also asks for) or a time-bound key.
- **Amendment A item 5 holds on Android 11 and later, for a different reason than expected.** For a key bound to exactly `AUTH_BIOMETRIC_STRONG | AUTH_DEVICE_CREDENTIAL`, `setInvalidatedByBiometricEnrollment` has no effect. AOSP binds such a key to the lock-screen SID only, so enrolling a fingerprint never invalidates it. This was measured and confirmed in the source.

The emulator is honest about the hardware. `KeyInfo.getSecurityLevel()` is `SOFTWARE` (0) and key attestation reports software. `FEATURE_STRONGBOX_KEYSTORE` is false, and asking for StrongBox throws `StrongBoxUnavailableException`. The core reported `software` throughout, and it also falls back to `software` when the platform call fails. **Nothing here measures a real TEE or StrongBox.**

Android 9 and 10 are answered from documentation only. No API 28 or 29 image was run.

## Results

Evidence tiers: **Emu** = measured on the API 35 emulator (software KeyMint). **AOSP** = AOSP source read on 2026-11-29 (UTC). **Docs** = developer.android.com read on 2026-11-29 (UTC), 2026-11-28 local. **Open** = not measurable here.

| # | Item | Result | Tier |
| --- | --- | --- | --- |
| 1a | `astra-ffi` cross-built for `x86_64-linux-android` with the NDK, Kotlin bindings generated from the Android `.so` | Pass | Emu |
| 1b | create → add → code → lock → unlock with a Keystore AES-256-GCM `WrappingKey`, no auth binding | Pass | Emu |
| 1c | The same with auth-bound keys behind a PIN: per-use, credential-only, time-bound | Pass | Emu |
| 2a | `KeyInfo` level on the emulator | `SOFTWARE` (0); attestation level 0, root "Droid Unregistered Device CA" | Emu |
| 2b | StrongBox | Absent: feature false, `StrongBoxUnavailableException` | Emu |
| 2c | The core never reports hardware unless `KeyInfo` says so | Pass: `deviceProtection` equals the mapped `KeyInfo` level, and is `software` when `protectionLevel()` throws | Emu |
| 3a | `setUserAuthenticationParameters(0, STRONG \| CREDENTIAL)` with no lock screen | Creation fails: "Secure lock screen must be enabled" | Emu |
| 3b | The same after `adb shell locksettings set-pin` | Created, `authType=3`; no biometric needed | Emu |
| 3c | Biometric enrolment change (0 → 1 → 2 fingers) | `STRONG \| CREDENTIAL` keys survive, with the PIN and with the finger. A biometric-only key is invalidated | Emu + AOSP |
| 3d | Lock screen removed | Every auth-bound key deleted; the Recovery Key still opens the vault | Emu |
| 4 | Android 9 and 10 `BiometricPrompt` with device-credential fallback | No crypto-bound fallback before API 30; time-bound key only | Docs; Open |
| 5 | One authentication for both unwraps | `CryptoObject`: no (1 prompt per cipher). Time-bound: yes, measured with the PIN | Emu |

## How it was run

- `scripts/build.sh` builds `astra-ffi` in release mode for `x86_64-linux-android`. The linker is `x86_64-linux-android28-clang` with `-z max-page-size=16384`. It then builds the host `uniffi-bindgen` and generates the Kotlin bindings from the Android `.so` with `[bindings.kotlin] android = true`. Last, it runs `gradle assembleDebug assembleDebugAndroidTest` (AGP 9.5.3, compileSdk 35, minSdk 28). The `.so` and the bindings go to `build/rust/` and are not committed.
- `scripts/device.sh` creates the AVD and boots it headless with `-no-window`, `QT_QPA_PLATFORM=offscreen`, and no `DISPLAY` or `WAYLAND_DISPLAY`. It installs both APKs and runs one test method per phase with `am instrument`, writing the `AstraSpike` logcat lines to `evidence/<phase>.txt`. `HOME`, `ANDROID_USER_HOME` and `ANDROID_EMULATOR_HOME` point to scratch. The adb server uses port 5137 and the emulator console port 5654, so the user's adb server on 5037 never saw it. The AVD lived in `~/.cache/astra-keystore-spike-avd`: the emulator needs 1.2 times the data partition free, and the scratch tmpfs had too little. It was deleted at the end.
- Phases ran in order, because each one changes the device:
  - `a_noLockScreen`, then `adb shell locksettings set-pin 1234`.
  - `b1_pinKeys`, then the screen was locked and unlocked with the PIN on the keyguard, then `b2_afterKeyguardUnlock` ran at once.
  - `b3_prompts`, `c0_enrolFingerprint`, `c1_afterEnrolment`, a second `c0` run, and `c2_afterSecondFingerprint`.
  - `adb shell locksettings clear --old 1234`, then `d_afterPinCleared`.
- Prompts are real framework `BiometricPrompt`s shown over `ProbeActivity`. The test typed the PIN with `input text 1234` and `input keyevent 66` in the emulator shell. For fingerprints, the host sent `adb emu finger touch <id>` every 2 s. Enrolment went through the Settings flow, driven by UiAutomator. Nothing bypassed a prompt.
- `KeystoreWrappingKey` counts `wrap` and `unwrap` calls, and every step logs the counts and the number of prompts.

## 1. The FFI with a Keystore key

Evidence: [`a_noLockScreen.txt`](evidence/a_noLockScreen.txt), [`b3_prompts.txt`](evidence/b3_prompts.txt)

**Build.**

- The `cdylib` from `crate-type` is all Android needs. The `.so` is 4.2 MB, needs only `libc`, `libm` and `libdl`, and its `LOAD` segments are 16 KB aligned (`0x4000`) with the linker flag. Without the flag, alignment was not measured.
- `uniffi-bindgen` reads the Android `.so` directly.
- With `android = true`, the bindings use `android.system.SystemCleaner` on API 34 and later and the JNA cleaner below that. They then need `androidx.annotation`. The default bindings also work on Android: they probe for `java.lang.ref.Cleaner` by reflection and fall back to JNA. Only `android = true` was run.
- JNA comes from `net.java.dev.jna:jna:5.19.1@aar`.
- The app builds with minSdk 28, but nothing ran below API 35.

**The wrapping key.** The key is AES-256, GCM, no padding, with randomised encryption: Keystore picks the IV. `wrap` returns `IV || ciphertext || tag`. `unwrap` initialises with `GCMParameterSpec(128, IV)` and passes the core's AAD through `updateAAD`.

| Step (key without auth binding) | wraps | unwraps | Result |
| --- | --- | --- | --- |
| `create(Device(Wrapping))` | 2 | 2 | ok, `deviceProtection = SOFTWARE` |
| unlock with a different Keystore key | 0 | 1 | refused, `DeviceKey(Failed)` from `AEADBadTagException` (`VERIFICATION_FAILED`); store stays locked |
| unlock | 0 | 2 | ok, TOTP code matches |
| Recovery Key unlock, then `enrolDevice` | 2 | 2 | ok, level restored |
| `replaceRecoveryKey(Device)` at level `SOFTWARE` | | | `CredentialTooWeak` |

Create and enrol each make 4 key operations: two seals, then two round-trip opens (`device_slots` in `astra-vault`). Unlock opens the User Key slot and the device identity slot, which makes 2 operations.

## 2. Protection level

Evidence: [`a_noLockScreen.txt`](evidence/a_noLockScreen.txt)

| Check | Emulator |
| --- | --- |
| `KeyInfo.getSecurityLevel()` | 0 (`SOFTWARE`) |
| `isInsideSecureHardware` / `isUserAuthenticationRequirementEnforcedBySecureHardware` | false / false |
| Key attestation of a sibling EC key | `attestationSecurityLevel=0`, `keyMintSecurityLevel=0`, version 300, root "O=Google Test LLC, CN=Droid Unregistered Device CA" |
| `FEATURE_STRONGBOX_KEYSTORE` | false; `setIsStrongBoxBacked(true)` → `StrongBoxUnavailableException` ("No StrongBox available") |
| `FEATURE_HARDWARE_KEYSTORE` | true, although the KeyMint is software |

The mapping used (`Keystore.protectionLevel`):

- API 31 and later: `STRONGBOX` → `strongBox` and `TRUSTED_ENVIRONMENT` → `tee`. Everything else maps to `software`, including `UNKNOWN_SECURE`.
- API 28 to 30: `isInsideSecureHardware` → `tee`, otherwise `software`.

Developer docs: "TRUSTED_ENVIRONMENT and STRONGBOX indicate that the key material resides in secure hardware" [K2]. For Android 9 and earlier they point to `isInsideSecureHardware()` [K1].

- **`FEATURE_HARDWARE_KEYSTORE` must not produce a label.** It is true on this software-only emulator, the same trap as `SecureEnclave.isAvailable` in the iOS Simulator.
- **The core keeps the level honest only as far as the platform code does.** `PlatformKey::protection_level` falls back to `software` when the callback fails (measured). Beyond that, the core cannot check a claim. The Kotlin mapping is the security-relevant code: the core lets a `tee` or `strongBox` device key reauthenticate, so a mapping that over-claims would widen that gate.
- **`KeyInfo` comes from the local keystore daemon.** Attestation would be stronger evidence, but verifying a chain on the device against a pinned Google root is a separate decision. This spike does not propose it.
- **A real TEE or StrongBox device was not available.** "Secure hardware (TEE)" and "StrongBox" are open until someone runs `a_noLockScreen` on a phone. It needs nothing but adb.

## 3. User-authentication binding on API 30 and later

Evidence: [`a_noLockScreen.txt`](evidence/a_noLockScreen.txt), [`b1_pinKeys.txt`](evidence/b1_pinKeys.txt), [`b2_afterKeyguardUnlock.txt`](evidence/b2_afterKeyguardUnlock.txt), [`b3_prompts.txt`](evidence/b3_prompts.txt), [`c1_afterEnrolment.txt`](evidence/c1_afterEnrolment.txt), [`c2_afterSecondFingerprint.txt`](evidence/c2_afterSecondFingerprint.txt), [`d_afterPinCleared.txt`](evidence/d_afterPinCleared.txt)

Key configurations (all AES-256-GCM, `setUserAuthenticationRequired(true)`):

| Alias | Parameters | No lock screen | PIN, no biometric | After 1st finger | After 2nd finger | PIN removed |
| --- | --- | --- | --- | --- | --- | --- |
| `per-use` | `(0, STRONG \| CREDENTIAL)`, invalidation default | fails [a] | ok, `authType=3`, `invalidatedByBiometricEnrollment=false` | valid; PIN unlock ok | valid | deleted |
| `per-use-keep` | `(0, STRONG \| CREDENTIAL)`, invalidation `false` | fails [a] | ok | valid; PIN and fingerprint unlock ok | valid | deleted |
| `per-use-2` | `(0, STRONG \| CREDENTIAL)`, default, created after the 1st finger | | | `invalidatedByBiometricEnrollment=false` | PIN ok, finger 2 ok | deleted |
| `credential-only` | `(0, CREDENTIAL)` | fails [a] | ok, `authType=1` | PIN unlock ok | valid | deleted |
| `timed` | `(10, STRONG \| CREDENTIAL)`, `false` | fails [a] | ok, `authTimeout=10` | valid | valid | deleted |
| `biometric-only` | `(0, STRONG)` | fails [b] | fails [b] | `biometric-only-2` created, `invalidatedByBiometricEnrollment=true` | **`KeyPermanentlyInvalidatedException`** | deleted |
| `legacy-timed` | `setUserAuthenticationValidityDurationSeconds(10)` | fails [a] | ok, `authType=3` | valid | valid | deleted |
| `legacy-per-use` | `setUserAuthenticationValidityDurationSeconds(-1)` | fails [b] | fails [b] | | | |

[a] `InvalidAlgorithmParameterException` ← `IllegalStateException: Secure lock screen must be enabled to create keys requiring user authentication`.
[b] `IllegalStateException: At least one biometric must be enrolled to create keys requiring user authentication for every use`.

**No lock screen.**

- No auth-bound key can be created.
- `BiometricManager.canAuthenticate` returns 11 (`NONE_ENROLLED`) for every authenticator set.
- On such a device the DWK can only be a key without auth binding, as in phase A, or there is no DWK and the vault uses the master password. Which one is a product decision (see Required changes).

**PIN set.**

- `STRONG | CREDENTIAL`, `CREDENTIAL` and time-bound keys are created without any enrolled biometric.
- Using a per-use key with no authentication fails at `doFinal`, not at `init`: `IllegalBlockSizeException` ← `KeyStoreException` "Key user not authenticated" (`KEY_USER_NOT_AUTHENTICATED`, -26).
- A time-bound key outside its window fails at `init` with `UserNotAuthenticatedException`.

**The keyguard unlock authorises time-bound keys.** The screen was locked and then unlocked with the PIN on the keyguard. 1.4 s later, `timed` and `legacy-timed` encrypted with no app prompt. The per-use keys did not.

So with a time-bound DWK, opening Astra within the window after unlocking the phone unlocks the vault with no prompt.

**Biometric enrolment.**

- The first finger (0 → 1) changed nothing.
- A second finger (1 → 2) invalidated only the biometric-only key.
- `STRONG | CREDENTIAL` keys kept working with the PIN and with either finger, whatever their invalidation flag (`per-use-2` used the default `true`).
- AOSP `KeyStore2ParameterUtils.addSids` explains this [S1]: when the type is exactly `AUTH_BIOMETRIC_STRONG | AUTH_DEVICE_CREDENTIAL`, the key gets only the root SID from gatekeeper ("Whatever unlocks the secure lock screen should authorize this key"). `isInvalidatedByBiometricEnrollment()` is consulted only for keys without `AUTH_DEVICE_CREDENTIAL`.
- `KeyInfo.isInvalidatedByBiometricEnrollment()` reports `false` for these keys [S2], which matches.
- The docs say the same in other words: invalidation applies to keys "valid for biometric authentication only" [K1].
- **Consequence:** the ADR's Android 11 binding already meets Amendment A item 5. An enrolment change never locks the person out on its own.

**Lock screen removed.**

- `locksettings clear` deleted every auth-bound key, including `timed` and `credential-only`. The aliases no longer exist.
- Unlock fails. With this spike's mapping, the core reports `DeviceKey(Unavailable)`.
- The Recovery Key unlock still worked and reported `needsDeviceEnrolment=true`.
- The key without auth binding (`plain`) survived and still unlocked.
- This is a real cause for design item 28's "Blocking: the key is missing", and it should map to `Invalidated` (see Required changes).

**"Use my screen lock only" (design item 15).** A `(0, AUTH_DEVICE_CREDENTIAL)` key with a `BiometricPrompt` that allows only `DEVICE_CREDENTIAL` and has a `CryptoObject` works on API 35: create, unlock, and unlock again after a fingerprint was enrolled. The option can be offered on Android 11 and later.

## 4. Android 9 and 10 (Docs, not run)

No API 28 or 29 image was downloaded. The API 29 x86_64 image is a 657 MiB zip and expands to several GB. Free space on `/` moved between 6.8 and 12 GB during the run, because other sessions were building, and the floor for this machine is 5 GB. Everything below is documentation, read on 2026-11-29 (UTC).

- **No `STRONG | CREDENTIAL` prompt.** AndroidX `setAllowedAuthenticators`: "DEVICE_CREDENTIAL alone is unsupported prior to API 30, and BIOMETRIC_STRONG | DEVICE_CREDENTIAL is unsupported on API 28-29. Setting an unsupported value on an affected Android version will result in an error" [X1].
- **No crypto-bound credential.** AndroidX `authenticate(info, crypto)`: crypto-based authentication "is incompatible with Class 2 (formerly Weak) biometrics and (prior to Android 11) device credential" [X2].
- **Per-use keys are biometric-only.** `setUserAuthenticationParameters` is API 30. Before it, a per-use key, meaning the default or a validity of -1, "can only use biometric authentication … wrapping it into a BiometricPrompt.CryptoObject" [K1].
  - Such a key needs an enrolled biometric to be created (measured on API 35 with `legacy-per-use`).
  - With the default `setInvalidatedByBiometricEnrollment(true)`, such keys "are irreversibly invalidated when a new biometric is enrolled, or when all existing biometrics are deleted" [K1].
- **Time-bound keys before API 30 are released by the lock screen.** The same page: keys "authorized to be used for a duration of time after a successful user authentication event can only use secure lock screen authentication … resolved by the user unlocking the secure lock screen … or by going through the confirm credential flow initiated by KeyguardManager.createConfirmDeviceCredentialIntent" [K1].
- **Credential fallback on 28 and 29 exists only without crypto.**
  - Framework API 29: `BiometricPrompt.Builder.setDeviceCredentialAllowed` [F1].
  - AndroidX: the deprecated `setDeviceCredentialAllowed`, or `BIOMETRIC_WEAK | DEVICE_CREDENTIAL`. Below API 29 the library launches `createConfirmDeviceCredentialIntent` in a separate activity [X1].
  - None of these can carry a `CryptoObject`.

**Answer.** On Android 9 and 10 there is no single key that both biometrics and the screen lock release, per operation, without being destroyed by an enrolment change.

- A per-use `CryptoObject` key there is biometric-only. Adding a finger would destroy it, which breaks Amendment A item 5.
- A time-bound key (`setUserAuthenticationValidityDurationSeconds(N > 0)`, which reports `authType=3` on API 35 as `legacy-timed`) survives enrolment changes. The documented way to release it is the screen lock: a keyguard unlock or `createConfirmDeviceCredentialIntent`.
- Whether a biometric success in a prompt without crypto also releases it on API 28 and 29 is **Open**.

So the documented Android 9 and 10 path is a time-bound DWK released by the screen-lock confirmation. A fingerprint there would be a convenience that may not release the key.

Open questions, needing an API 28 or 29 device or image:

- Whether the prompt behaves as documented, and whether a Class 3 fingerprint in a prompt without crypto releases a time-bound key.
- Whether a Class 2 biometric success authorises a time-bound key. Expected not: Keystore auth tokens come from Class 3 biometrics and the credential. Not verified.
- Whether `KeyguardManager.createConfirmDeviceCredentialIntent` alone is a usable "Use my screen lock only" path there.

Until those are checked, the design's choice stands: hide "Use my screen lock only" on Android 9 and 10.

## 5. Two unwraps per unlock

Evidence: [`b3_prompts.txt`](evidence/b3_prompts.txt)

**One `CryptoObject` covers one `Cipher`.** Two ciphers were initialised on the same per-use key, and the prompt authorised the first one with the PIN.

| Cipher | Initialised | `doFinal` |
| --- | --- | --- |
| 1 | before the prompt, inside the `CryptoObject` | ok |
| 2 | before the prompt, not in the `CryptoObject` | `KEY_USER_NOT_AUTHENTICATED` |
| 3 | after the prompt succeeded | `KEY_USER_NOT_AUTHENTICATED` |

**Counts through the core:**

| Key | Step | wraps | unwraps | Prompts | Time with PIN entry |
| --- | --- | --- | --- | --- | --- |
| per-use, `CryptoObject` per call | create | 2 | 2 | 4 | 12.1 s |
| per-use, `CryptoObject` per call | unlock | 0 | 2 | 2 | 6.0 s |
| credential-only, `CryptoObject` per call | create / unlock | 2 / 0 | 2 / 2 | 4 / 2 | 12.2 s / 6.0 s |
| time-bound 10 s, one prompt without crypto first (PIN; fingerprint not measured) | create + unlock | 2 | 4 | 1 | 0.04 s after the prompt |
| time-bound, 11 s later | unlock | 0 | 1 | 0 | `DeviceKey(Unavailable)` from `UserNotAuthenticatedException` |
| time-bound, after a new prompt | unlock | 0 | 2 | 1 | ok |

**The callback is synchronous.** The core calls `unwrap` and waits. The IV, and so the `Cipher`, exists only inside that call. The Kotlin key therefore shows the prompt on the main thread and blocks the calling thread until it finishes. This worked because `AstraStore.unlock` ran on the instrumentation thread. The app must never call `unlock`, `create` or `enrolDevice` on the main thread.

**Recommendation.** Keep the per-use `CryptoObject` key. It is the one pattern where each authentication is tied to one operation, and the keyguard does not authorise it. Reach one prompt per unlock by changing the core so an unlock makes one device-key operation: wrap the device identity seed under the User Key instead of under the DWK. That is the same change the Apple spike asks for in its item 4b, so one core decision settles both platforms. With it:

- Unlock is 1 prompt.
- Create and enrol are 2 prompts: wrap, then the round-trip check. They would be 1 if the round-trip check were dropped or done in software, which is a separate decision.

A time-bound key gets to one prompt with no core change. It was measured with the PIN only: releasing it with a fingerprint was not measured, on API 35 or below. It is weaker in two measured ways: anything in the app process can use the key during the window, and a keyguard unlock opens the window too. Use it only on Android 9 and 10, where it is the only way to offer a fallback (item 4), with the shortest window that covers one unlock.

## Required changes

### ADR 0002, Android row

1. **Gate:** API 30 and later: a per-use key, `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG | AUTH_DEVICE_CREDENTIAL)`, and `BiometricPrompt` with `setAllowedAuthenticators(BIOMETRIC_STRONG | DEVICE_CREDENTIAL)` and one `CryptoObject` per `Cipher`. This replaces "CryptoObject details unverified". Record that `setInvalidatedByBiometricEnrollment` has no effect on this combination, and that enrolment changes do not invalidate it (Emu + AOSP).
2. **Lock screen precondition:** an auth-bound DWK needs a secure lock screen. Without one, the ADR must choose between two options. One is a DWK without auth binding, which opens the vault with no prompt and is still labelled by `KeyInfo`. The other is no DWK, so the vault is "Password only". This needs a maintainer decision.
3. **Removing the lock screen deletes the DWK.** The Recovery Key or the master password then opens the vault, followed by re-enrolment. Add this to the threat model's availability notes, and to design item 28 as a cause of "the key is missing".
4. **Label:** from `KeyInfo.getSecurityLevel()` on API 31 and later, and `isInsideSecureHardware()` on API 28 to 30. `UNKNOWN_SECURE` and `UNKNOWN` read "Software". Never use `FEATURE_HARDWARE_KEYSTORE`, which is true on the software emulator. Show "StrongBox" only when `setIsStrongBoxBacked(true)` succeeded and `KeyInfo` says `STRONGBOX`.
5. **"Use my screen lock only" on Android 11 and later:** a `(0, AUTH_DEVICE_CREDENTIAL)` key with a `DEVICE_CREDENTIAL` prompt and a `CryptoObject`. Measured working, so design item 15 is unblocked for Android 11 and later.
6. **Amendment A item 5, Android 9 and 10:** a time-bound key (`setUserAuthenticationValidityDurationSeconds(N > 0)`), released by the screen-lock confirmation (`createConfirmDeviceCredentialIntent`, or the AndroidX credential fallback that uses it). Never a biometric-only per-use key. The docs say only the secure lock screen releases such a key, so offering a fingerprint there needs a measurement first. "Use my screen lock only" stays hidden. This rests on Docs; confirm on an API 28 or 29 device before release.

### Core and FFI

1. **One device-key operation per unlock** (core, needs a maintainer decision, shared with the Apple spike's item 4b): wrap the device identity seed under the User Key. Without it, Android shows 2 prompts per unlock and 4 per create or enrol.
2. **Kotlin error mapping** (no FFI change):
   - `KeyPermanentlyInvalidatedException`, or a missing alias, → `Invalidated`.
   - `UserNotAuthenticatedException`, and `KeyStoreException` with `KEY_USER_NOT_AUTHENTICATED` → `Unavailable`.
   - A prompt cancel → `Cancelled`.
   - `AEADBadTagException` → `Failed`.
   - This spike mapped a missing alias to `Unavailable`; the app must use `Invalidated`, so the UI shows "the key is missing" rather than "try again".
3. **`uniffi.toml`:** add `android = true` under `[bindings.kotlin]` when the Android app starts. It needs `androidx.annotation`.
4. **Android build:** keep `cdylib`. Link with `-C link-arg=-Wl,-z,max-page-size=16384`, measured as 16 KB aligned. An `aarch64-linux-android` build was not done; real phones need it.
5. **Threading:** document that `create`, `unlock`, `enrolDevice` and the reauthenticating calls block on a prompt in the device-key callback, so they must run off the main thread. Async foreign traits in UniFFI would avoid the blocking thread, but that is not needed for correctness.

## What was left on this machine

| Item | Size | Undo |
| --- | --- | --- |
| `~/Android/Sdk/ndk/30.0.16248370` (NDK r30, via `sdkmanager`) | 2.3 GB | `~/Android/Sdk/cmdline-tools/latest/bin/sdkmanager --uninstall "ndk;30.0.16248370"` |
| rustup target `x86_64-linux-android` for 1.99.1 | 145 MiB | `rustup target remove --toolchain 1.99.1 x86_64-linux-android` |
| `netsimd` process (PID 4115828), started by this spike's emulator at 23:36 | | Still running: another session's `halo_phone` emulator, started at 23:50, holds open connections to it, and killing it would cut that emulator's virtual network. Stop it with `kill 4115828` after `halo_phone` exits |
| `/tmp/android-luna/netsimd/` logs from that `netsimd` | < 1 MB | `rm -r /tmp/android-luna/netsimd` once no emulator is running |

- The AVD (`~/.cache/astra-keystore-spike-avd`) was deleted with `avdmanager delete avd`. The Gradle home, the Android user home, the cargo target dir and the spike's `build/` and `.gradle/` were in scratch or the worktree and were deleted after the push.
- `~/.android` and `~/.gradle` were compared with snapshots. In `~/.android`, the only changes, at 23:50, came from the `halo_phone` emulator on port 5554. New files in `~/.gradle` belong to a HaloAndroid build (Gradle 9.9.3). This spike used Gradle 9.9.0 with its own Gradle home.
- No cmake was installed; nothing in the build needed it.

## Sources

Read on 2026-11-29 between 04:46 and 04:50 UTC (2026-11-28 local):

- [K1] `KeyGenParameterSpec.Builder` (`setUserAuthenticationParameters`, `setUserAuthenticationValidityDurationSeconds`, `setInvalidatedByBiometricEnrollment`): https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec.Builder ; Android Keystore system: https://developer.android.com/privacy-and-security/keystore
- [K2] `KeyInfo.getSecurityLevel`: https://developer.android.com/reference/android/security/keystore/KeyInfo
- [F1] Framework `BiometricPrompt.Builder.setDeviceCredentialAllowed` (API 29, deprecated in 30): https://developer.android.com/reference/android/hardware/biometrics/BiometricPrompt.Builder
- [X1] AndroidX `BiometricPrompt.PromptInfo.Builder` (`setAllowedAuthenticators`, `setDeviceCredentialAllowed`): https://developer.android.com/reference/androidx/biometric/BiometricPrompt.PromptInfo.Builder
- [X2] AndroidX `BiometricPrompt.authenticate(PromptInfo, CryptoObject)`: https://developer.android.com/reference/androidx/biometric/BiometricPrompt ; guide: https://developer.android.com/identity/sign-in/biometric-auth
- [S1] AOSP `KeyStore2ParameterUtils.addSids`, `refs/heads/main`: https://android.googlesource.com/platform/frameworks/base/+/refs/heads/main/keystore/java/android/security/keystore2/KeyStore2ParameterUtils.java
- [S2] AOSP `AndroidKeyStoreSecretKeyFactorySpi` (how `KeyInfo` derives `invalidatedByBiometricEnrollment`), `refs/heads/main`: https://android.googlesource.com/platform/frameworks/base/+/refs/heads/main/keystore/java/android/security/keystore2/AndroidKeyStoreSecretKeyFactorySpi.java

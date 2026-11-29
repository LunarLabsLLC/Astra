# Apple keystore spike

- Date: 2026-11-28
- Machine: the shared build Mac. Mac mini (Macmini9,1), Apple M1, macOS 27.2.1, Xcode 27.2, Swift 6.4.2. It has no Touch ID sensor and no Touch ID accessory paired. Simulator: iPhone 17, iOS 27.2.
- Core under test: PR #4 (`feat/ffi-bindings`) at `456597761bceeaa40ca37fe8eb845c05922a462d`, UniFFI 0.33.0, p256 0.14.0. Exact versions are in [`evidence/versions.txt`](evidence/versions.txt).
- Gate from ADR 0002: the Apple rows of the platform key wrapping table, and the open Apple items in Amendment A item 5.

## Verdict

**ADR 0002's Secure Enclave row holds.** The device-agreement construction from PR #4 works end to end with a real Secure Enclave key, through the generated Swift bindings. An unsigned CLI on the M1 created a vault and unlocked it in a new process from the key's `dataRepresentation`. It refused a different Secure Enclave key, then unlocked again with the Recovery Key and re-enrolled the device.

**The "Apple without Secure Enclave" row holds only for signed apps.** The Keychain wrapping key works in an app process on the simulator, with class `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`. On macOS it needs the data protection keychain, and that needs an entitlement only a provisioning profile can grant. Unsigned and ad-hoc builds get no Keychain path.

Three conditions come with the verdict:

- **Fixed access-control flags.** Every biometry flag fails at key creation on a Mac with no enrolled biometrics, even when it is OR'd with `.devicePasscode`. Use `.userPresence`.
- **No Secure Enclave label in the simulator.** `SecureEnclave.isAvailable` is `true` there and key creation succeeds, so availability alone must never produce that label.
- **One prompt per unlock is not proven.** An unlock calls `agree` twice. Whether one `LAContext` covers both calls needs a person at a Touch ID Mac or an iPhone.

## Results

Evidence tiers: **M1** = measured on the build Mac. **Sim** = measured in the iOS Simulator. **Docs** = Apple documentation fetched on 2026-11-28. **Open** = not measurable here.

| # | Item | Result | Tier |
| --- | --- | --- | --- |
| 1a | SE P-256 key agreement: create, export SEC1, ECDH with a core ephemeral key, wrap/unwrap through PR #4 | Pass | M1 |
| 1b | Persistence through `dataRepresentation` in a new process | Pass | M1 |
| 1c | Unsigned CLI with no keychain access group | Pass for SE keys; Keychain fails with -34018 | M1 |
| 1d | `.privateKeyUsage`, `.userPresence`, `.biometryCurrentSet`, `.biometryAny`, `.devicePasscode` with no person present | Measured; prompts not completed | M1 |
| 2 | Keychain wrapping key, `…WhenUnlockedThisDeviceOnly`, exact class names | Pass in an app process | Sim; macOS: M1 (fails unsigned) |
| 3 | Simulator: what works, how to detect the SE, honest labels | Measured; `isAvailable` is not enough | Sim |
| 4a | Flags for "Use my passcode only" | `[.privateKeyUsage, .devicePasscode]` | M1 + Docs |
| 4b | `LAContext` reuse across the two `agree` calls of one unlock | 2 calls measured; one prompt not proven | M1 + Docs; Open |
| 4c | Behaviour after a biometric enrolment change | From docs | Docs; Open |
| 5 | The recommended configuration (`WhenUnlockedThisDeviceOnly` + `.userPresence`) created and used on an unlocked device | Not run: the screen stayed locked and no person was present | Open |

## How it was run

- Setup on the Mac: Rust 1.99.1 through rustup with `RUSTUP_HOME=~/astra-spike/rustup`, `CARGO_HOME=~/astra-spike/cargo` and `--no-modify-path`, plus the `aarch64-apple-ios-sim` target. PR #4's `core/` and `spec/` go to `~/astra-spike/core-pr4` (`git archive 4565977 core spec rust-toolchain.toml`), and this directory to `~/astra-spike/apple-keystore`.
- `scripts/build.sh` builds `astra-ffi` from PR #4 and generates the Swift bindings with UniFFI's `uniffi-bindgen`. It compiles `cli/main.swift` and `Sources/KeystoreProbe` against them with `swiftc`, and builds `astra-ffi` as a static library for `aarch64-apple-ios-sim` with `cargo rustc --crate-type staticlib`. The bindings are generated on each run and not committed.
- `scripts/macos.sh` runs every macOS probe, one process per probe, each under a 30-second alarm. It writes `evidence/01` to `03`.
- `scripts/simulator.sh` runs two test bundles with `xcodebuild test`: the Swift package's hostless tests, and `Host/ProbeHost.xcodeproj`, a minimal app that hosts the same probes. Signing is "Sign to Run Locally" (`CODE_SIGN_IDENTITY=-`, no team, no profile). It writes `evidence/04`.
- **No person was present.** Every run was over ssh while the console screen was locked (`CGSSessionScreenIsLocked = true`). Keys that need authentication were used with `LAContext.interactionNotAllowed = true`. Such a call fails at once with "user interaction required" and shows no prompt. Nothing tried to get around a prompt.
- The SE vault test uses `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` (`SPIKE_ACCESSIBLE=afterFirstUnlock`), because `WhenUnlocked` keys failed in this session (see 1d). The class only changes when the key may be used. It does not change the construction.
- macOS Keychain calls always set `kSecUseDataProtectionKeychain`, so no probe touched a file-based keychain.

## 1. macOS Secure Enclave through CryptoKit

Evidence: [`01-macos-secure-enclave.txt`](evidence/01-macos-secure-enclave.txt), [`02-macos-access-control.txt`](evidence/02-macos-access-control.txt)

**Format.** First a software check: CryptoKit's `P256.KeyAgreement` was given the secrets from `spec/vectors/crypto/device-agreement.json`.

- Its `x963Representation` is 65 bytes starting with `04`, and equals `device_public_hex` and `ephemeral_public_hex`.
- The shared secret from `sharedSecretFromKeyAgreement` equals `shared_secret_hex`.
- `hkdfDerivedSymmetricKey(SHA256, salt: empty, sharedInfo: label || ephemeral || device)` equals `wrapping_subkey_hex`.
- CryptoKit's raw shared secret and public-key encoding are therefore exactly what `astra-crypto` expects. No conversion is needed.

**Secure Enclave.**

- `SecureEnclave.P256.KeyAgreement.PrivateKey(compactRepresentable: false, accessControl:, authenticationContext:)` creates the key.
- `publicKey.x963Representation` is 65 bytes starting with `04`.
- A software ephemeral key's ECDH with the SE public key equals the SE's `sharedSecretFromKeyAgreement` result (32 bytes).

**Through PR #4.** `cli/main.swift` implements the generated `AgreementKey` protocol over the SE key.

| Step | `public_key` calls | `agree` calls | Result |
| --- | --- | --- | --- |
| `AstraStore.create(.device(.agreement))` | 2 | 0 | `deviceProtection = secureEnclave`; TOTP code matches the RFC 6238 seed |
| New process: unlock with a fresh SE key | | | Refused (`WrongCredential`), store stays locked |
| New process: unlock with the key restored from `dataRepresentation` | 2 | 2 | Unlocked; code matches; no re-enrolment needed |
| Recovery Key unlock, then `enrolDevice` | 2 | 0 | Re-enrolled |
| Unlock after re-enrolment | 2 | 2 | Unlocked |

The two `agree` calls per unlock are the two device-wrapped slots: the User Key (`astra-vault` `store/mod.rs`) and the device identity seed (`store/identity.rs`). Wrapping needs only the public key, so create and enrol never touch the private key.

**Persistence.** `dataRepresentation` is an opaque blob: 324 bytes with `.privateKeyUsage`, 427 with `.userPresence`, 351 with `.devicePasscode`. The app stores it as a file. `init(dataRepresentation:authenticationContext:)` restored it in a later process.

**No keychain access group.**

- The Secure Enclave path needs no Keychain item and no entitlement. It works in a linker-signed ad-hoc CLI with no team.
- The Keychain path does not work there: see item 2.

**Access-control flags, no person present.** Every key below was created with `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`:

| Flags (all with `.privateKeyUsage`) | Create | Public key after restore | `agree` with interaction disabled |
| --- | --- | --- | --- |
| none | ok | ok | ok |
| `.userPresence` | ok | ok | `LAError -1004` user interaction required |
| `.devicePasscode` | ok | ok | `LAError -1004` user interaction required |
| `.biometryCurrentSet` | `LAError -1000` authentication failure | | |
| `.biometryAny` | `LAError -7` biometry not enrolled | | |
| `.biometryCurrentSet, .or, .devicePasscode` | `LAError -1000` | | |
| `.biometryAny, .or, .devicePasscode` | `LAError -7` | | |

The successful creations ran with interaction disabled, so creating a key needs no prompt. The failed creations failed the same way when interaction was allowed. The prompts this spike could not complete are the `agree` calls of `.userPresence` and `.devicePasscode` keys.

Findings:

- **On this Mac, with no biometrics enrolled and no Touch ID accessory paired, no biometry flag could be used.** That includes `biometryCurrentSet` OR'd with the passcode. Apple documents `.userPresence` as equivalent to `.biometryAny, .or, .devicePasscode` [D4], yet `.userPresence` was created and the explicit OR was refused. Astra must not build its own OR'd flags. Confirm the OR result on a device with enrolled biometrics before treating it as general.
- **The public key needs no authentication.** `unwrap_with_agreement` calls `public_key()` before `agree()`. Only `agree` prompts, so the FFI shape needs no change for this.
- **`kSecAttrAccessibleWhenUnlockedThisDeviceOnly` keys could not be created in this session.** Every flag returned `errSecInteractionNotAllowed` (-25308), with or without a context. The session was ssh and the console screen was locked, and the two causes were not separated: no unlocked control run was possible. For biometry flags the LocalAuthentication check failed first. If the cause is the screen lock, as the class's documented meaning suggests [D10], an SE unwrap works only while the Mac is unlocked. That suits an interactive unlock, but not work done in the background while the device is locked.

## 2. Keychain wrapping key (Apple without a Secure Enclave)

Evidence: [`03-macos-keychain.txt`](evidence/03-macos-keychain.txt), [`04-simulator.txt`](evidence/04-simulator.txt)

**Class names.** Constant values read at runtime on macOS and in the simulator:

| Constant | Stored value |
| --- | --- |
| `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` | `aku` |
| `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` | `akpu` |
| `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` | `cku` |
| `kSecAttrAccessibleWhenUnlocked` | `ak` |

The ADR's "this-device-only class" is `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`. Apple: "accessed only while the device is unlocked by the user … Items with this attribute do not migrate to a new device" [D10]. `…WhenPasscodeSetThisDeviceOnly` is stricter. It refuses storage on a device with no passcode and makes the item unavailable if the passcode is removed [D2]. That would leave a passcode-less device with no device key at all, so the ADR's choice of `…WhenUnlockedThisDeviceOnly` stands.

**Simulator, app process.**

- A random 32-byte key was stored as `kSecClassGenericPassword` with `kSecAttrSynchronizable = false`.
- Read back, its attributes were `pdmn = aku` and `sync = 0`.
- CryptoKit `ChaChaPoly` with the key wrapped a 32-byte User Key into 60 bytes and unwrapped it. A different AAD was refused.
- The same run with `.userPresence` access control also round-tripped with interaction disabled, so **the simulator does not enforce user presence** The reason was not determined. Prompts cannot be tested in the simulator.
- Signing was ad-hoc with no team and no embedded profile. Xcode added only a simulated `application-identifier` entitlement, and that was enough.

**Simulator, hostless test bundle.** `-34018` (`errSecMissingEntitlement`). This says nothing about apps: an SPM test bundle has no app identifier.

**macOS.**

- Unsigned CLI: `SecItemAdd` with `kSecUseDataProtectionKeychain` returns `-34018` for both classes.
- Ad-hoc signed with a `keychain-access-groups` entitlement: the process is killed at launch (exit 137, `Killed: 9`).
- `kSecAttrAccessible` applies to data protection keychain items on macOS [D10]. TN3137: the access groups come from code-signing entitlements, and "These entitlements must be authorized by a provisioning profile"; the file-based keychain is "on the road to deprecation" [D11].
- So on macOS the Keychain row needs a build signed with a provisioning profile that grants an application identifier. Development and CI builds without one have no Keychain path. They must report "Password only", or use the SE where present.

**FFI note.** `WrappingKey` leaves the AEAD to the platform. On Apple that means CryptoKit (`ChaChaPoly` here). This is a reviewed platform library, not Astra code, but the ADR should name it.

## 3. iOS Simulator

Evidence: [`04-simulator.txt`](evidence/04-simulator.txt)

| Check | Simulator result |
| --- | --- |
| `SecureEnclave.isAvailable` | **`true`** |
| SE key agreement: create, restore, `agree` | Works; ECDH equals software. `dataRepresentation` is 143 bytes (324 on the M1), a different format. What backs it was not determined. The labelling rule below holds either way |
| Vector check in CryptoKit | Pass |
| Keychain wrapping key in an app | Pass (`aku`, not synchronizable) |
| User presence on Keychain items | Not enforced |
| `LAContext` | `biometryType = 2` (Face ID), biometrics "not enrolled", `deviceOwnerAuthentication` evaluable, `domainState.biometry.stateHash` 32 bytes |

The simulator cannot show whether the hardware path, prompts or invalidation work. It is useful for format and Keychain plumbing only.

**Detection and honest labels.** Use this order. Each step falls through to the next on failure.

1. On a real device (`#if !targetEnvironment(simulator)`), with `SecureEnclave.isAvailable` true: create the agreement key. Label "Protected by the Secure Enclave" (`ProtectionLevel.secureEnclave`) only if creation succeeded. The ADR already requires this. The new part is excluding the simulator.
2. In the simulator, or if SE creation failed: use the Keychain wrapping key, and only if `SecItemAdd` succeeded. Label "Protected by the Keychain".
3. Otherwise: "Password only".

Apple names the hardware as A7 or later on iOS, and on Mac "a Mac with the Touch Bar and Touch ID or with an M1 or later" [D12]. That list is narrower than the ADR's "Apple silicon and T2 Macs". Detection must rest on steps 1 and 2, never on a model list.

## 4. Open Apple items in the ADR

### 4a. "Use my passcode only"

`[.privateKeyUsage, .devicePasscode]` with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`. Apple: "Constraint to access an item with a passcode" [D3].

- Measured: the key is created without enrolled biometrics. Its public key reads without authentication, and `agree` requires interaction.
- Not observed: the prompt itself. On a Mac it is expected to ask for the login password.

For biometric unlock, use `[.privateKeyUsage, .userPresence]`:

- Apple: "Biometry doesn't have to be available or enrolled. The item is still accessible by Touch ID even if fingers are added or removed, or by Face ID if the user is re-enrolled" [D4].
- Measured: created on a Mac with no biometrics.
- This meets Amendment A item 5: an enrolment change never locks the person out, and the passcode always remains.

Do not use `.biometryCurrentSet` or `.biometryAny` for the DWK, alone or OR'd. They cannot be created without enrolled biometrics (measured).

### 4b. `LAContext` reuse and the two `agree` calls

- Measured: one unlock makes 2 `agree` calls. Without a shared context, the documented default is "a new context will be created, used once, and discarded" [D7], which means two prompts.
- Documented: for Keychain operations, a context passed through `kSecUseAuthenticationContext` "that has been previously authenticated" lets "the operation … succeed without asking user for authentication" [D7].
- CryptoKit's `init(dataRepresentation:authenticationContext:)` takes a context [D8], but its page states no reuse rule.
- Apple also warns that a previous successful evaluation does not guarantee the next one [D9].
- `touchIDAuthenticationAllowableReuseDuration` [D6] covers reuse of the device-unlock fingerprint, not reuse between operations, so it does not apply.

Expected design: create one `LAContext` per unlock and evaluate it once with `evaluateAccessControl(_:operation: .useKeyKeyExchange, localizedReason:)`. Then restore the key with that context and run both `agree` calls. **Not proven here.**

Manual test, needed before the iOS and macOS apps ship:

- Run `keystore-spike` (or the app) on a Touch ID Mac and on an iPhone, with `.userPresence` and `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, while the device is unlocked and a person is present. This also serves as the control run for the -25308 result in 1d.
- Count the prompts per unlock, once with one shared evaluated context and once without.

If the shared context still prompts twice, the fix is in the core: wrap the device identity seed under the User Key, so that an unlock needs one `agree`. That changes the ADR's "Per device, wrapped by DWK" for the DSK and needs a maintainer decision.

### 4c. Biometric enrolment change

From docs only, because this Mac has no biometrics:

- `.biometryCurrentSet`: "The item is invalidated if fingers are added or removed for Touch ID, or if the user re-enrolls for Face ID" [D1].
- `.biometryAny`: "still accessible … if fingers are added or removed" [D2].
- `.userPresence`: unaffected [D4].

Apple documents no rule for an invalidated `biometryCurrentSet` OR'd with `.devicePasscode`. On this Mac that combination cannot even be created without enrolled biometrics.

To detect a change, LocalAuthentication offers `LAContext.domainState` (iOS 18, macOS 15) [D5]. `evaluatedPolicyDomainState` is deprecated since iOS 18 and macOS 15, and its page notes that its value differs between processes [D5]. Whether `domainState` behaves the same was not checked. With `.userPresence` Astra does not need to detect a change at all.

Manual test: on a Touch ID Mac, create a `.userPresence` key, add a finger, and confirm `agree` still succeeds after the prompt.

## Required changes

### ADR 0002

1. Apple SE row, gate column: `[.privateKeyUsage, .userPresence]` for biometric unlock, `[.privateKeyUsage, .devicePasscode]` for "Use my passcode only", class `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`. Never biometry-only flags (measured on one Mac without biometrics; confirm on a device with enrolled biometrics). Before the row is final, create and use this configuration once on an unlocked device with a person present (item 5).
2. Apple SE row, label: "only after the SE key was created successfully **on a device, never in the simulator**."
3. Apple without SE row: class `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` (`aku`, verified), not synchronizable, data protection keychain. Requires a signed build with an application identifier; unsigned and ad-hoc macOS builds fall back to "Password only". The wrap AEAD is CryptoKit `ChaChaPoly`.
4. Amendment A item 5, Apple part: answered by `.userPresence` (docs plus creation measured). Prompt behaviour after re-enrolment is a manual test.
5. New: `…WhenUnlockedThisDeviceOnly` SE keys could not be created over ssh with the console locked (-25308; cause not isolated, see 1d). If the lock is the cause, SE use is impossible while the device is locked. Any extension or background task that must unwrap while locked needs its own decision. This spike does not settle it.
6. Mac hardware list: replace "Apple silicon and T2 Macs" with Apple's wording [D12] and runtime detection.

### FFI (PR #4 or a follow-up)

1. `ProtectionLevel` has no Keychain value. The Apple Keychain path would have to report `keyring` (the Linux label) or `software`. Add `keychain`.
2. `astra-ffi` builds as `cdylib` and `lib`. iOS needs a static library: `cargo rustc --crate-type staticlib` builds for `aarch64-apple-ios-sim` (measured). Add `staticlib` to `crate-type` and an XCFramework step when the app work starts. Linking it into a simulator app was not done here.
3. Error mapping, done in Swift with no FFI change:
   - `LAError.userCancel` → `Cancelled`.
   - `-1004` (user interaction required) and `errSecInteractionNotAllowed` (-25308, device locked) → `Unavailable`.
   - A biometric invalidation → `Invalidated`.
4. Only if 4b fails: a single device-wrapped slot per unlock (see 4b).
5. No change is needed for SEC1 encoding, the shared-secret format or `public_key()`. All three matched as they are.

## What was left on the build Mac

The spike ran in `~/astra-spike`, with Rust under `~/astra-spike/rustup` and `~/astra-spike/cargo` (installed with `--no-modify-path`). The removals and what remains are recorded in infradocs `apple/README.md` (2026-11-29 03:19Z entry).

## Sources

Apple Developer documentation, read through its JSON endpoint on 2026-11-28:

- [D1] `biometryCurrentSet`: https://developer.apple.com/documentation/security/secaccesscontrolcreateflags/biometrycurrentset
- [D2] `biometryAny`: https://developer.apple.com/documentation/security/secaccesscontrolcreateflags/biometryany ; `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` behaviour from "Accessing Keychain Items with Face ID or Touch ID": https://developer.apple.com/documentation/localauthentication/accessing-keychain-items-with-face-id-or-touch-id
- [D3] `devicePasscode`: https://developer.apple.com/documentation/security/secaccesscontrolcreateflags/devicepasscode
- [D4] `userPresence`: https://developer.apple.com/documentation/security/secaccesscontrolcreateflags/userpresence
- [D5] `LAContext.domainState`: https://developer.apple.com/documentation/localauthentication/lacontext/domainstate ; `evaluatedPolicyDomainState`: https://developer.apple.com/documentation/localauthentication/lacontext/evaluatedpolicydomainstate
- [D6] `touchIDAuthenticationAllowableReuseDuration`: https://developer.apple.com/documentation/localauthentication/lacontext/touchidauthenticationallowablereuseduration
- [D7] `kSecUseAuthenticationContext`: https://developer.apple.com/documentation/security/ksecuseauthenticationcontext
- [D8] `SecureEnclave.P256.KeyAgreement.PrivateKey.init(dataRepresentation:authenticationContext:)`: https://developer.apple.com/documentation/cryptokit/secureenclave/p256/keyagreement/privatekey/init(datarepresentation:authenticationcontext:)
- [D9] `evaluateAccessControl(_:operation:localizedReason:reply:)`: https://developer.apple.com/documentation/localauthentication/lacontext/evaluateaccesscontrol(_:operation:localizedreason:reply:)
- [D10] `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`: https://developer.apple.com/documentation/security/ksecattraccessiblewhenunlockedthisdeviceonly ; `kSecUseDataProtectionKeychain`: https://developer.apple.com/documentation/security/ksecusedataprotectionkeychain ; `errSecMissingEntitlement`: https://developer.apple.com/documentation/security/errsecmissingentitlement
- [D11] TN3137, On Mac keychain APIs and implementations: https://developer.apple.com/documentation/technotes/tn3137-on-mac-keychains
- [D12] Protecting keys with the Secure Enclave: https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave

# Roadmap

Astra has completed phase 2. Phases 3 and 4 are in progress. Nothing has been released: there is no App Store, Play Store or desktop release, and nothing is audited.

What exists today:

- The Rust core in `core/`: one-time codes, `otpauth://` parsing, crypto wrappers, an encrypted local vault store with backups and restore, a local account registry and signed vault commits checked at unlock, a full key rotation to a new User Key epoch, a UniFFI binding layer for Swift and Kotlin, a sync client, and import from Bitwarden, Bitwarden Authenticator, Proton Authenticator and Proton Pass exports.
- An iPhone app in `apps/ios`, shipped to the internal TestFlight group only, builds 1 to 9 of version 0.1.0. It creates and unlocks vaults, shows and manages codes, imports from Bitwarden, Proton Authenticator and Proton Pass (Authy has re-add guidance only, since Authy has no export), turns on sync, and signs up for or links to a Scala Cloud account. Its automated tests run in the iOS Simulator.
- A Linux desktop app in `apps/desktop` (Tauri 2) that runs from source for development. It uses the Secret Service keyring and can turn on sync. It is not packaged or released.
- A hosted sync service for internal testers at `sync.scala.gg/astra`, run by Scala Studios. Uploads over 2 MiB are not supported yet.

Still open:

- Real-device checks. The Apple, Linux desktop and Android keystore spikes passed their gates, but their manual checks are open: Apple (Touch ID or iPhone prompts, enrolment change, unlocked-device run), Linux (KDE shortcut key press, ksecretd round trip, Orca speech), and Android (a real device run for TEE and StrongBox, and Android 9 and 10). The iPhone app's Secure Enclave path is not verified on a real device, so no key protection is claimed.
- The Android app runs from source on an emulator only; it is not signed or released and has not run on a real device. macOS and Windows apps are not started. The Windows spike is deferred until a Windows machine is available.
- Linux packaging, device management and revocation, device-less recovery, advanced authentication (phase 5) and the public release gate (phase 6).
- An independent audit. An internal security review of the core was done and its blocking findings were fixed; it is not an independent audit.

Everything else below is a plan. Phases and priorities come from the product requirements draft (v0.1) and are proposals until a maintainer approves them. No dates are set.

Phases are build stages. A release is cut only when the phase 6 gate passes.

## Phases

| Phase | Name | Status | Scope | Exit criteria |
| --- | --- | --- | --- | --- |
| 0 | Discovery | Done | Product requirements, competitor matrix, user interviews, threat model draft, stack decision proposed | Maintainers approve product direction. Open questions have owners and dates. The stack decision is recorded |
| 1 | Design | Nearly done | Identity, design system, tokens, flows for add, import, backup, recovery, lock and approval. Accessibility annotations. Reference-device list and provisional performance targets | Maintainers approve the visual identity. Engineering reviews security-sensitive flows |
| 2 | Security foundation | Done (Windows spike deferred: no Windows machine). A test build with SBOMs and checksums runs on Shipyard on every push to main; it is not signed while GitHub Actions is not running | Final threat model, key and vault design, cryptographic library review, CI scanning, signed-release pipeline, repository skeleton | Threat model reviewed. Stack decision approved. A test build produces signed artifacts and an SBOM |
| 3 | Core authenticator | In progress: iPhone app on internal TestFlight (builds 1 to 9), with import from Bitwarden, Proton Authenticator and Proton Pass. Linux desktop and Android apps run from source, not packaged or released. macOS and Windows apps not started | One-time codes, entry management, import and export, vault, app lock on iOS, Android and Linux | Every requirement assigned to phase 3 is met |
| 4 | Sync and recovery | In progress: account registry, vault commits and key rotation done. Sync is built into the iPhone and Linux desktop apps and runs against the hosted tester service at `sync.scala.gg/astra`, with Scala Cloud sign-up and linking on iPhone. No self-hosted release, device management or revocation UI, or device-less recovery | Encrypted backup, recovery secret, end-to-end sync, self-hosted service, device list | Every requirement assigned to phase 4 is met. Engineering review of sync is complete |
| 5 | Advanced authentication | Not started | Approval protocol with number matching, passkey provider, optional Halo integration, published specs and reference verifier, macOS and Windows, widgets and tray | Every requirement assigned to phase 5 is met |
| 6 | Production readiness | Not started | Independent audit, accessibility audit, performance tuning, store submission, signed releases, SBOM, docs, disclosure process, beta | Audit report published. Zero open WCAG 2.2 AA failures. Every P0 criterion re-run. Maintainers approve the release |

The requirement-to-phase table is in section 10.1 of the product requirements. The product requirements, ADRs and other documents named here are in `docs/`, which is kept local.

### Phase 0 record

What phase 0 produced, all as drafts or proposals:

- product requirements, draft v0.1
- competitor matrix, draft v0.1
- preliminary threat model with an engineering review section
- architecture overview, proposal
- ADR 0001 (technology stack) and ADR 0002 (cryptography), both Accepted 2026-11-28
- platform restrictions research, preliminary
- a proposed design direction and tokens, not approved

Phase 0 is marked done by the maintainer. The documents do not hold the user interview record or the owners and dates for the open questions that the exit criteria name.

## Decisions waiting for approval

Each of these needs a maintainer before it binds.

| Decision | State | Needed by |
| --- | --- | --- |
| Technology stack (ADR 0001) | Accepted 2026-11-28. The Linux desktop spike passed on 2026-11-28 and Tauri 2 is kept for Linux ([`spikes/linux-desktop/RESULT.md`](spikes/linux-desktop/RESULT.md)). Four spikes still gate it; a failed spike reopens that choice: the iOS extension, the Android credential provider, the Windows plugin authenticator (deferred: no Windows machine), and reproducible core builds | Recorded in phase 0, approved by the end of phase 2. Not yet met: the four spikes above are open |
| Cryptography (ADR 0002) | Accepted 2026-11-28: RustCrypto and dalek primary, libsodium fallback for unaudited crates. An external cryptography review before 1.0 | Approval and an external cryptography review before any release (ADR 0002). Library review is phase 2 scope |
| Visual identity | Approved by the maintainer. Phase 1 design is nearly done, and the Phase 3 screens are designed | Done |
| iOS background push against SLF-05 | Decided 2026-11-28: operator opt-in exception to SLF-05, off by default; default self-hosted installs show requests when the app opens | Done |
| Push gateway: multi-app or separate instance | Agreed with Halo 2026-11-28: separate `astra-push` deployment of the HaloPush code, one reviewed PR for env-selected event sets, per-server send-only credentials. Astra never uses Halo's push credentials | Phase 5 |
| Sign-in approvals in Astra, access-request approvals in the Halo app | Decided 2026-11-28. Sign-in approvals use the Astra protocol. Governance and admin approvals stay in the Halo app | No date set. Related PRD questions OQ-6 and OQ-13 are due in phase 1 |
| External audit: vendor, scope and budget | Approved in principle 2026-11-28; vendor, scope and budget not chosen. Astra will not be called audited before a report is published | Phase 2 (PRD question OQ-7) |
| License | Private and proprietary for now (owner, 2026-11-28). Revisit if any part is opened up, including whether the sync service shares a license | Before any public release (PRD question OQ-5) |
| Minimum OS versions | Accepted 2026-11-28: iOS and iPadOS 18, macOS 14, Android 9 (14 for passkeys), Windows 11, and Linux distributions with GNOME 48 or Plasma 6 for global shortcuts | Phase 1 (PRD question OQ-11) |

Also open and due at phase 0 exit:

- whether the first public release waits for phase 5, or ships the P0 scope only (OQ-1)
- whether Scala Studios runs a hosted sync service, or self-hosting is the only route at launch (OQ-2). The hosted tester service at `sync.scala.gg/astra` does not decide this

The engineering review of the threat model also proposes a configurable hold on device-less restore with the Recovery Key. The review says it limits a stolen printed Recovery Key without adding any server-side recovery path. Accepted 2026-11-28 and folded into threat model T16.

## What this roadmap does not promise

- No date, version number or store availability.
- No claim that any feature works, is hardware-backed, is end-to-end encrypted or has been audited.
- No commitment to P2 items, which are unscheduled.

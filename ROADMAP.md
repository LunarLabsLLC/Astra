# Roadmap

Astra has completed phase 2. Phases 3 and 4 are in progress. Early 0.x builds of the Linux and Windows apps are published. There is no App Store or Play Store release, and nothing is audited.

What exists today is listed in the [README](README.md).

Still open:

- Real-device checks. The Apple, Linux desktop and Android keystore spikes passed their gates, but their manual checks are open: Apple (Touch ID or iPhone prompts, enrolment change, unlocked-device run), Linux (KDE shortcut key press, ksecretd round trip, Orca speech), and Android (a real device run for TEE and StrongBox, and Android 9 and 10). The iPhone app's Secure Enclave path is not verified on a real device, so no key protection is claimed.
- The Android app has internal tester builds on Google Play and is not released; its Keystore path has been checked only on an emulator. The macOS app is not started. The Windows app keeps its device key in Windows Credential Manager; a TPM key and Windows Hello are not built, and the installer is not code-signed.
- Device-less recovery, advanced authentication (phase 5) and the public release gate (phase 6).
- An independent audit. An internal security review of the core was done and its blocking findings were fixed; it is not an independent audit.

Everything else below is a plan. Phases and priorities come from the product requirements draft (v0.1) and are proposals until a maintainer approves them. No dates are set.

Phases are build stages. The 0.x releases are early builds for trying Astra out. Version 1.0 is cut only when the phase 6 gate passes.

## Phases

| Phase | Name | Status | Scope | Exit criteria |
| --- | --- | --- | --- | --- |
| 0 | Discovery | Done | Product requirements, competitor matrix, user interviews, threat model draft, stack decision proposed | Maintainers approve product direction. Open questions have owners and dates. The stack decision is recorded |
| 1 | Design | Nearly done | Identity, design system, tokens, flows for add, import, backup, recovery, lock and approval. Accessibility annotations. Reference-device list and provisional performance targets | Maintainers approve the visual identity. Engineering reviews security-sensitive flows |
| 2 | Security foundation | Done (Windows TPM and Windows Hello spike still open) | Final threat model, key and vault design, cryptographic library review, CI scanning, signed-release pipeline, repository skeleton | Threat model reviewed. Stack decision approved. A test build produces signed artifacts and an SBOM |
| 3 | Core authenticator | In progress: iPhone and Android apps on internal test tracks, with import from Bitwarden, Proton Authenticator and Proton Pass. Linux and Windows apps have early 0.x builds. macOS app not started | One-time codes, entry management, import and export, vault, app lock on iOS, Android and Linux | Every requirement assigned to phase 3 is met |
| 4 | Sync and recovery | In progress: account registry, vault commits and key rotation done. Sync is built into the iPhone and Linux desktop apps and runs against the hosted tester service at `sync.lunarlabs.dev/astra`, with Scala Cloud sign-up and linking on iPhone. No self-hosted release or device-less recovery | Encrypted backup, recovery secret, end-to-end sync, self-hosted service, device list | Every requirement assigned to phase 4 is met. Engineering review of sync is complete |
| 5 | Advanced authentication | Not started | Approval protocol with number matching, passkey provider, optional Halo integration, published specs and reference verifier, macOS and Windows, widgets and tray | Every requirement assigned to phase 5 is met |
| 6 | Production readiness | Not started | Independent audit, accessibility audit, performance tuning, store submission, signed releases, SBOM, docs, disclosure process, beta | Audit report published. Zero open WCAG 2.2 AA failures. Every P0 criterion re-run. Maintainers approve the release |

## What this roadmap does not promise

- No date, version number or store availability.
- No claim that any feature works, is hardware-backed, is end-to-end encrypted or has been audited.
- No commitment to P2 items, which are unscheduled.

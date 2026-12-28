# Agent instructions

Read this before changing anything in this repository.

## Conventions

- Commits: Conventional Commits 1.0.0, enforced by commitlint (`.commitlintrc.json`). Types: feat, fix, perf, refactor, security, docs, style, test, build, ci, chore, revert. Lowercase type, header at most 72 characters, `!` or a `BREAKING CHANGE:` footer for breaking changes.
- Branches: `feat/`, `fix/`, `security/`, `refactor/`, `docs/`, `chore/`, `release/`.
- Hooks: lefthook (`lefthook.yml`). Never use `--no-verify`.
- Releases: semantic-release decides the version and creates the tag; git-cliff writes `CHANGELOG.md` and release notes. Never tag, bump versions or edit the changelog by hand.

## Issue tracking

[Astra in Scala Suite](https://plane.scala.gg/scala-suite/projects/1d04a751-7ba2-47af-aa8e-732381209691/issues/) (`ASTRA`) is the source of truth for work items. Use [GitHub](https://github.com/LunarLabsLLC/Astra) for code, branches, commits and pull requests.

- Before starting, search Plane by item key, original GitHub URL and title, including completed and archived items. Reuse the match. Create new tasks in Plane only. Include the Plane key and link in the PR description.
- Preserve historical GitHub links. When migrating history, include open and closed issues. Import each comment as a separate reply on the matching Plane item. Keep the original author, date and source permalink for every issue and comment.
- Plane numbers differ from GitHub numbers. Match issues by repository and issue number, then match comments on that issue by permalink or GitHub comment ID. Use `external_source=github` with `external_id=ScalaStudios/Astra#<number>` for issues and `ScalaStudios/Astra#issuecomment-<id>` for comments. Import only missing records.
- Update the same Plane item after every push, PR change, merge and verification. Keep commit and PR links, check results and blockers current. Record the branch and progress after each push and the review status after each PR change.
- After merge, link the merge commit and record the target branch and remaining verification or rollout. If a PR closes without merging, record why and what remains.
- After verification, record what ran, where, the result and evidence, including failures or skipped checks. Keep active work In Progress through review and testing. Mark Done only when the scope is complete, required changes have merged and verification has passed. Reopen the item if verification fails.
- Use approved session credentials. If access fails, report the pending update and request access securely. Never put credentials or vault data in Plane, GitHub, logs or repository files.

### GitHub sync

[Sync issue to Plane](.github/workflows/plane.yml) keeps Plane in step with GitHub issues. It needs the `PLANE_API_KEY` Actions secret.

- Opened: creates a missing item in the default state and posts one backlink on GitHub.
- Commented: copies the comment. Bot comments and pull request comments are skipped.
- Closed: Done when completed, otherwise Cancelled. Reopened: Backlog.

Imported IDs keep the old repository name, `ScalaStudios/Astra`. Changes made in Plane are not copied to GitHub. If a run fails, check it and retry before creating anything by hand.

## Checks

Run the commands in `lefthook.yml` before claiming work is done. Report only checks that actually ran, with their result.

## Security

- Never commit secrets, keys, `.env` files or credentials. gitleaks runs on every commit and in CI.
- Never disable, skip or weaken gitleaks, Trivy, commitlint or CI jobs to make a pipeline pass. Exceptions go in `.trivyignore.yaml` or `.gitleaks.toml` with a statement, a narrow path and an expiry.
- Pin third-party CI actions to full commit SHAs.

## Boundaries

Do not push, publish, deploy or release without explicit authorization from a maintainer.

## Product

Astra is a cross-platform authenticator by LunarLabs LLC (copyright holder), licensed under the [LunarLabs Open Source License 1.0](LICENSE). Tagline: "Your identity. Without boundaries." It works fully without Halo or any Scala Studios cloud service; Halo integration is optional. Identifiers follow the Halo apps: `gg.scala.astra` on Apple and Android, domain `scala.gg`.

Status: phase 2 complete. Phases 3 and 4 are in progress. The iPhone app in `apps/ios` is on the internal TestFlight group only (0.1.0, builds 1 to 9; automated tests run in the iOS Simulator), with import from Bitwarden, Proton Authenticator and Proton Pass, sync, and Moonstead sign-up and account linking. The Linux desktop app in `apps/desktop` (Tauri 2) runs from source with the Secret Service keyring as its device key and has sync; it is not packaged or released. Sync runs against a hosted tester service at `sync.lunarlabs.dev/astra`; the server code is not in this repo. The Android app in `apps/android` (Kotlin, Jetpack Compose, Android 10 and later) has internal tester builds on Google Play and is not released: create and unlock a vault with an Android Keystore device key behind the system biometric or screen-lock prompt, a master password or the Recovery Key, codes, copy, add by QR scan, setup key or setup link, edit, Trash and import, plus sync and device screens not yet run against a sync server. It was run on an Android 15 emulator only, where the Keystore is software-backed; Moonstead sign-in is not on Android yet. macOS and Windows apps are not started. The Rust core in `core/` has OTP (HOTP/TOTP), otpauth parsing, an encryption primitives wrapper, the vault record envelope, an encrypted local vault store with backups and restore, a local account registry and signed, hash-chained vault commits that cover every record and are checked at unlock, User Key epochs with a resumable full key rotation and a local HPKE recovery copy of the User Key, a sync client (`core/crates/astra-sync`), import parsing (`core/crates/astra-import`), and a UniFFI binding layer for Swift and Kotlin (`core/crates/astra-ffi`). The Linux desktop, Apple keystore and Android keystore spikes passed their gates but are not product code and have manual checks open; the iPhone app's Secure Enclave path is not verified on a real device; the Windows spike is deferred (no Windows machine). An internal security review of the core was done and its blocking findings fixed; it is not an independent audit. The iPhone and desktop apps list a synced account's devices and can revoke one. No public release, self-hosted sync release or device-less recovery exists, and nothing is audited. Never describe a feature as working, hardware-backed or audited unless code and tests in this repo prove it.

## Model delegation

All delegated work runs on Claude Opus 5.5 at effort medium (owner decision, 2026-11-29). Fable, Sonnet and Haiku are no longer used. The roles stay separate even though one model fills them:

| Role | Owns | Agent file |
| --- | --- | --- |
| Design | UI/UX: identity, design system, tokens, screens, flows, motion, accessibility, copy, visual QA of built screens | `.claude/agents/astra-design.md` |
| Engineering | Architecture, stack, cryptography, protocols, security, backend, platforms, infra, tests, CI, releases, code review, implementing approved designs | `.claude/agents/astra-engineering.md` |
| Docs | Technical and routine documentation | `.claude/agents/astra-docs.md`, `.claude/agents/astra-docs-light.md` |

- Engineering never redesigns a screen or adds a visual component outside the design system. A needed UI change goes to a design task.
- Design never overrides a security decision. Engineering validates every security-sensitive design and every security sentence.
- Security docs are reviewed by an engineering task before they count.
- Delegate with T3 `delegate_task` on the Claude provider, model `claude-opus-5-5`, option `effort: medium`. If the model is unavailable, say so. Never claim a model ran when it did not.

## Approval gates

Ask a maintainer before: changing product direction, finalizing the visual identity, irreversible architecture choices (ADR 0001 and 0002 were accepted 2026-11-28), anything that weakens security, paid services, production deploys, destructive git operations.

## Sources of truth

`docs/` holds the PRD, architecture, ADRs, threat model, design and status. It is local and gitignored by the owner's rule; do not commit it unless a maintainer changes that rule.

## Code rules

- No code comments. Names carry meaning. The only exception: an `@author Luna` and `@date` tag on Kotlin and Java classes.
- Never implement cryptographic primitives. Use reviewed libraries only.
- Never send secrets or vault data to logs, analytics, crash reports or telemetry.

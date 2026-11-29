# Agent instructions

Read this before changing anything in this repository.

## Conventions

- Commits: Conventional Commits 1.0.0, enforced by commitlint (`.commitlintrc.json`). Types: feat, fix, perf, refactor, security, docs, style, test, build, ci, chore, revert. Lowercase type, header at most 72 characters, `!` or a `BREAKING CHANGE:` footer for breaking changes.
- Branches: `feat/`, `fix/`, `security/`, `refactor/`, `docs/`, `chore/`, `release/`.
- Hooks: lefthook (`lefthook.yml`). Never use `--no-verify`.
- Releases: semantic-release decides the version and creates the tag; git-cliff writes `CHANGELOG.md` and release notes. Never tag, bump versions or edit the changelog by hand.

## Checks

Run the commands in `lefthook.yml` before claiming work is done. Report only checks that actually ran, with their result.

## Security

- Never commit secrets, keys, `.env` files or credentials. gitleaks runs on every commit and in CI.
- Never disable, skip or weaken gitleaks, Trivy, commitlint or CI jobs to make a pipeline pass. Exceptions go in `.trivyignore.yaml` or `.gitleaks.toml` with a statement, a narrow path and an expiry.
- Pin third-party CI actions to full commit SHAs.

## Boundaries

Do not push, publish, deploy or release without explicit authorization from a maintainer.

## Product

Astra is a cross-platform authenticator by Scala Studios (developer, publisher and copyright holder). Tagline: "Your identity. Without boundaries." It works fully without Halo or any Scala Studios cloud service; Halo integration is optional. Never associate Astra with LunarLabs. Identifiers follow the Halo apps: `gg.scala.astra` on Apple and Android, domain `scala.gg`.

Status: phase 2 complete. Phase 3 is in progress: the first slice of the Linux desktop app in `apps/desktop` (Tauri 2) is on main, unpackaged and unreleased, with the Secret Service keyring as its device key; iOS, Android, macOS and Windows apps are not started. Phase 4 core work is in progress: the account registry and vault commits are done; there is no sync and no server. The Rust core in `core/` has OTP (HOTP/TOTP), otpauth parsing, an encryption primitives wrapper, the vault record envelope, an encrypted local vault store with backups and restore, a local account registry and signed, hash-chained vault commits that cover every record and are checked at unlock, and a UniFFI binding layer for Swift and Kotlin (`core/crates/astra-ffi`). The Linux desktop, Apple keystore and Android keystore spikes passed their gates but are not product code and have manual checks open; the Windows spike is deferred (no Windows machine). An internal security review of the core was done and its blocking findings fixed; it is not an independent audit. No released app, Apple or Android keystore integration, sync or release exists, and nothing is audited. Never describe a feature as working, hardware-backed or audited unless code and tests in this repo prove it.

## Model delegation

| Model | Owns | Agent file |
| --- | --- | --- |
| Claude Fable 5.2, effort xhigh | All UI/UX and design: identity, design system, tokens, screens, flows, motion, accessibility, visual QA of built screens | `.claude/agents/astra-design.md` |
| Claude Opus 5.5 | Engineering: architecture, stack, cryptography, protocols, security, backend, platforms, infra, tests, CI, releases, code review, implementing approved designs | `.claude/agents/astra-engineering.md` |
| Claude Sonnet 5.5 | Substantial technical docs: architecture, API, protocols, self-hosting, security architecture, contributor guides, ADR write-ups | `.claude/agents/astra-docs.md` |
| Claude Haiku 5.5 | Routine docs: README updates, changelog text, release notes, formatting, typos, consistency | `.claude/agents/astra-docs-light.md` |

- Engineering never redesigns a screen or adds a visual component outside the design system. A needed UI change goes back to design.
- Design never overrides a security decision. Engineering validates every security-sensitive design.
- Security docs written by Sonnet or Haiku are reviewed by Opus before they count.
- Delegate with T3 `delegate_task` on the Claude provider (`claude-fable-5-2` with `effort: xhigh`, `claude-opus-5-5`, `claude-sonnet-5-5`, `claude-haiku-5-5`); all four were confirmed available on 2026-11-28. If a model is unavailable, say so. Never claim a model ran when it did not.

## Approval gates

Ask a maintainer before: changing product direction, finalizing the visual identity, irreversible architecture choices (ADR 0001 and 0002 were accepted 2026-11-28), anything that weakens security, paid services, production deploys, destructive git operations.

## Sources of truth

`docs/` holds the PRD, architecture, ADRs, threat model, design and status. It is local and gitignored by the owner's rule; do not commit it unless a maintainer changes that rule.

## Code rules

- No code comments. Names carry meaning. The only exception: an `@author Luna` and `@date` tag on Kotlin and Java classes.
- Never implement cryptographic primitives. Use reviewed libraries only.
- Never send secrets or vault data to logs, analytics, crash reports or telemetry.

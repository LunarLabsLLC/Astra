# Contributing

Astra is in early development. The repository holds the shared Rust core in `core/`, the iPhone app in `apps/ios`, the Android app in `apps/android` and the Linux desktop app in `apps/desktop`. The iPhone and Android apps reach internal testers only. The sync server code is not in this repository, and there is no public release.

To report a security problem, follow [SECURITY.md](SECURITY.md) and do not open an issue.

## Before you start

Open an issue before you start on anything large: a change to product direction, the stack, the cryptography, a protocol or the visual identity. Describe the problem first and the proposal second. Maintainers must approve these before they bind:

- product direction and the visual identity
- irreversible architecture choices (the stack decision is Proposed until approved)
- anything that weakens security
- paid services, production deploys and destructive git operations

Small fixes such as a typo or an obvious error can go straight to a pull request.

## Setup

1. Install [lefthook](https://lefthook.dev) and [gitleaks](https://github.com/gitleaks/gitleaks). Node.js with `npx` is needed for the commit message check.
2. Install [rustup](https://rustup.rs) and [cargo-deny](https://github.com/EmbarkStudios/cargo-deny). `rust-toolchain.toml` pins the Rust version, and rustup installs it on first use.
3. Run `lefthook install` once after cloning.

The hooks run today:

- before each commit: gitleaks on staged changes, a check that refuses sensitive files such as `.env`, keys and credential files, and `cargo fmt --check` when Rust files are staged
- on each commit message: commitlint
- before each push: `cargo clippy -D warnings`, `cargo deny check` and `cargo test` in `core/`

Never bypass hooks with `--no-verify`. Fix the cause instead.

`spec/tools/check_signatures.py` re-checks the vector signatures and opens the HPKE recovery blob with the `cryptography` version pinned in `spec/tools/requirements-signatures.txt`. It is a manual check, not a required CI job.

Fuzz targets live in `core/fuzz` and need a nightly toolchain and [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz): `cargo +nightly fuzz run otpauth_parse corpus/otpauth_parse seeds/otpauth_parse`.

## Branches

Branch from `main` using `<type>/<short-description>`: `feat/`, `fix/`, `security/`, `refactor/`, `docs/`, `chore/`, `release/`.

## Commits

Commits follow [Conventional Commits 1.0.0](https://www.conventionalcommits.org/en/v1.0.0/):

```
<type>(<optional scope>): <lowercase imperative summary, max 72 chars in the header>

<optional body, wrapped at 100>

<optional footers, e.g. BREAKING CHANGE: ..., Refs: #123>
```

Types: `feat`, `fix`, `perf`, `refactor`, `security`, `docs`, `style`, `test`, `build`, `ci`, `chore`, `revert`. Mark breaking changes with `!` after the type or scope and a `BREAKING CHANGE:` footer. One logical change per commit.

## Pull requests

- The PR title is a Conventional Commit header. It becomes the squash commit.
- Fill in every section of the template: summary, implementation, testing, security and breaking changes. Say what you ran. Never write a check result you did not see.
- CI must be green. It runs on Shipyard: it checks the PR title and commits, scans the full history for secrets, runs rustfmt, clippy, cargo-deny, the tests and a release build of the Rust core, builds and tests the desktop and Android apps, builds and tests the iPhone app in the iOS Simulator on a Mac runner, and runs Trivy and an SBOM. Jobs for an app are skipped when a pull request does not touch it or the core.
- Security findings are fixed or recorded as scoped, expiring exceptions in `.trivyignore.yaml` or `.gitleaks.toml`. Never disable or weaken a scanner to get past a finding.
- Third-party CI actions are pinned to full commit SHAs.

## Rules for code

- **No code comments.** Names carry the meaning. If a block needs a comment, rename or restructure it.
- **Never implement a cryptographic primitive.** Use reviewed libraries only. Adding or changing a cryptographic dependency needs engineering review.
- **Never send secrets or vault data to logs, analytics, crash reports or telemetry.** This includes seeds, keys, push handles and challenge contents.
- **Never commit secrets,** keys, `.env` files or credentials.
- **Reuse before writing.** Look for an existing helper, type or pattern first, and extend it rather than writing a second one.
- **Do not claim what the code does not do.** Docs, comments in pull requests, store text and UI copy must not describe a feature as working, hardware-backed, end-to-end encrypted or audited unless code, tests and a report prove it.
- Work that must also pass with Halo absent is tested with Halo absent. Halo features are additive.

## Design changes

Identity, design tokens, screens, flows, motion and accessibility belong to the design authority. Engineering implements approved designs and does not add a visual component or redesign a screen outside the design system. If a build needs a UI change, send it back to design. Design never overrides a security decision, and engineering validates every security-sensitive design.

## Documentation

- Describe only what exists or is explicitly marked planned.
- Security documents are reviewed by engineering before they count.
- The `docs/` folder is kept local and is gitignored. Do not commit or push it unless a maintainer changes that rule.
- Do not edit `CHANGELOG.md` by hand.

## Releases

Releases are cut by semantic-release from `main` (and the `alpha`, `beta` and `rc` prerelease branches). The `release` workflow starts only by hand, only on a protected release branch, and only for a commit whose Shipyard run passed. `main` is not protected today, so the workflow does not release anything yet. Do not create tags, bump versions or edit `CHANGELOG.md` by hand. Nothing is published without explicit authorization from a maintainer.

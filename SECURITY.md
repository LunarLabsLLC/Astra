# Security policy

Astra is an authenticator, so its security matters to every account it protects. Thank you for reporting problems responsibly.

## Status

Astra has completed phase 2 of the roadmap (security foundation). Sync design is accepted and sync core work is starting. The Rust core in `core/` has one-time code generation, `otpauth://` parsing, a wrapper around the encryption primitives, the vault record envelope, an encrypted local vault store with backups and restore, and a UniFFI binding layer for Swift and Kotlin. Three keystore spikes (Linux desktop, Apple and Android) passed their gates, but they are not product code and have manual checks still open; the Windows spike is deferred. An internal security review of the core was done and its blocking findings were fixed. That review is not an independent audit. There is no app, no platform keystore integration, no sync and no release. Nothing here has been independently audited, and no security property is claimed as shipped. The designs in the project's documents are proposals and may change.

## Supported versions

There are no releases yet, so there is nothing to patch. Once releases exist, only the latest minor release line receives security fixes. Prereleases (`-alpha`, `-beta`, `-rc`) are not supported.

## Reporting a vulnerability

Do not open a public issue. Email security@scala.gg and include:

- affected version or commit
- reproduction steps or proof of concept
- impact as you understand it

You get an acknowledgement within 3 working days and a status update at least every 7 days until the issue is resolved. Fixes ship as `security:` commits and appear under **Security** in the changelog. Coordinated disclosure happens once a fixed release is available.

Weaknesses in the proposed design, such as a gap in the key hierarchy, the sync protocol or the approval protocol, are in scope and can be reported the same way.

## Scope

In scope now:

- this repository: its documents, configuration, CI workflows and release tooling
- the shared Rust core in `core/` and its file formats and test vectors

In scope once the code exists:

- every client and extension that uses the core
- the sync server and the approval relay, whether run by Scala Studios or self-hosted
- the push gateway as used by Astra
- the file formats and protocols Astra publishes
- the build, signing and release pipeline

Out of scope:

- Halo and other relying parties. Report those to their own projects.
- A fully compromised operating system on an unlocked device. The threat model records this as an assumption.
- Vulnerabilities in the operating systems, keystores and secure hardware Astra relies on. Report those to their vendors.
- Loss of data because the user lost every device, the Recovery Key and every backup. The design does not allow Scala Studios or a server operator to recover it.

Test only against your own devices and your own instances. Do not access or change other people's data.

## Independent audit

No independent security audit has taken place. An audit scoped to Astra is a planned release requirement. It needs maintainer approval of the budget before it is commissioned. Astra's documents, store listings and releases will not describe it as audited until a report is published, and then only within that report's scope. Some cryptographic libraries proposed in the design have no third-party audit on record, and are gated behind a review. See ADR 0002 in the project documents.

## Verifying releases

This section is a plan. No release exists and no artifact is signed yet. The pipeline below is the proposed design.

Planned for every release:

- Platform signing first: Apple Developer ID signing and notarization, Windows code signing, Android release signing, then checksums over the signed files.
- `SHA256SUMS` over every artifact, signed with Sigstore (`SHA256SUMS.sigstore.json`). Sigstore does not replace platform signing.
- SBOMs in CycloneDX and SPDX form (`sbom.cdx.json`, `sbom.spdx.json`) covering the Rust, Swift, Gradle and npm dependencies.
- Secret, vulnerability and image scans in CI, with no known critical vulnerability shipped.
- Dependencies pinned by lockfile and CI actions pinned to full commit SHAs.
- Reproducible builds of the shared core, once a spike shows they are achievable.

When the first release exists, this section will give the exact commands. The shape for a GitHub-built release is:

```sh
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/ScalaStudios/Astra/.github/workflows/release.yml@refs/heads/main" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  SHA256SUMS
sha256sum -c SHA256SUMS
```


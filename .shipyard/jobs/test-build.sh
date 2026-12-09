#!/usr/bin/env bash
set -euo pipefail

export CARGO_TERM_COLOR=always RUSTUP_AUTO_INSTALL=0
target=x86_64-unknown-linux-gnu
.shipyard/jobs/rust-setup.sh
archive=$(.shipyard/bin/fetch.sh "https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/syft_${SYFT_VERSION}_linux_amd64.tar.gz" "$SYFT_SHA256")
tar -xzf "$archive" -C /usr/local/bin syft

dist=/w/dist
gen=$(mktemp -d)
sbom=$(mktemp -d)
mkdir -p "$dist"
cd core
syft scan dir:. --exclude './target/**' -o "cyclonedx-json=$sbom/sbom.cdx.json" -o "spdx-json=$sbom/sbom.spdx.json"
test "$(jq '[.components[] | select(.type == "library")] | length' "$sbom/sbom.cdx.json")" -gt 0
cargo build -p astra-ffi --lib --release --locked
cargo build -p astra-ffi --bin uniffi-bindgen --features bindgen --locked
cp target/release/libastra_ffi.so "$dist/libastra_ffi-$target.so"
for language in kotlin swift; do
  target/debug/uniffi-bindgen generate --library "$dist/libastra_ffi-$target.so" --language "$language" --no-format --out-dir "$gen/$language"
done
grep -rqx 'package gg.scala.astra.ffi' "$gen/kotlin"
test -s "$gen/swift/AstraFFI.swift"
test -s "$gen/swift/AstraFFIFFI.h"
test -s "$gen/swift/AstraFFIFFI.modulemap"
for language in kotlin swift; do
  tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -C "$gen/$language" -cf - . | gzip -n > "$dist/astra-ffi-$language.tar.gz"
done

cd "$dist"
SYFT_FILE_METADATA_SELECTION=all syft scan dir:. -o "cyclonedx-json=$sbom/sbom-artifacts.cdx.json" -o "spdx-json=$sbom/sbom-artifacts.spdx.json"
test "$(jq '[.components[] | select(.type == "file")] | length' "$sbom/sbom-artifacts.cdx.json")" -eq 3
mv "$sbom"/*.json .
find . -maxdepth 1 -type f ! -name SHA256SUMS -printf '%P\n' | LC_ALL=C sort | xargs -r sha256sum -- > SHA256SUMS
sha256sum -c SHA256SUMS

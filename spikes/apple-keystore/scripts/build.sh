#!/bin/sh
set -eu

spike="${ASTRA_SPIKE_HOME:-$HOME/astra-spike}"
export RUSTUP_HOME="$spike/rustup" CARGO_HOME="$spike/cargo" PATH="$spike/cargo/bin:$PATH"
core="$spike/core-pr4/core"
here=$(cd "$(dirname "$0")/.." && pwd)
build="$here/build"
mkdir -p "$build"

cargo build --manifest-path "$core/Cargo.toml" --locked --release -p astra-ffi
(cd "$core" && cargo run --locked --release -q --features bindgen --bin uniffi-bindgen -- \
  generate --library "$core/target/release/libastra_ffi.dylib" --language swift --out-dir "$build/bindings")

swiftc -O -swift-version 5 -module-name Spike \
  -I "$build/bindings" -Xcc -fmodule-map-file="$build/bindings/AstraFFIFFI.modulemap" \
  -L "$core/target/release" -lastra_ffi -Xlinker -rpath -Xlinker "$core/target/release" \
  "$here"/Sources/KeystoreProbe/*.swift "$here/cli/main.swift" "$build/bindings/AstraFFI.swift" \
  -o "$build/keystore-spike"
codesign -dv "$build/keystore-spike" 2>&1 | grep -E '^(Identifier|Signature|CodeDirectory|TeamIdentifier)'

cargo rustc --manifest-path "$core/Cargo.toml" --locked --release -p astra-ffi --lib \
  --target aarch64-apple-ios-sim --crate-type staticlib
ls -l "$core/target/aarch64-apple-ios-sim/release/libastra_ffi.a"

cp "$spike/core-pr4/spec/vectors/crypto/device-agreement.json" "$here/Tests/KeystoreProbeTests/device-agreement.json"

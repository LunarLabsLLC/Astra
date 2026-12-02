#!/bin/sh
set -eu

ios=$(cd "$(dirname "$0")/.." && pwd)
core=$(cd "$ios/../../core" && pwd)
generated="$ios/AstraKit/Generated"
targets="aarch64-apple-ios aarch64-apple-ios-sim"
export IPHONEOS_DEPLOYMENT_TARGET=18.0

for target in $targets; do
  cargo rustc --manifest-path "$core/Cargo.toml" -p astra-ffi --lib --release --locked \
    --crate-type staticlib --target "$target"
done

rm -rf "$generated"
mkdir -p "$generated/bindings" "$generated/headers" "$generated/AstraFFI"
(cd "$core" && cargo run -p astra-ffi --release --locked -q \
  --features bindgen --bin uniffi-bindgen -- generate \
  --library "$core/target/aarch64-apple-ios-sim/release/libastra_ffi.a" \
  --language swift --out-dir "$generated/bindings")

cp "$generated/bindings/AstraFFIFFI.h" "$generated/headers/"
cp "$generated/bindings/AstraFFIFFI.modulemap" "$generated/headers/module.modulemap"
cp "$generated/bindings/AstraFFI.swift" "$generated/AstraFFI/AstraFFI.swift"

(cd "$core" && cargo tree -p astra-ffi --locked -e normal --target aarch64-apple-ios --prefix none \
  --format "{p} · {l}") | sed -e 's/ (.*)//' | grep -v '^astra-' | sort -u > "$generated/Licences.txt"

xcodebuild -create-xcframework \
  -library "$core/target/aarch64-apple-ios/release/libastra_ffi.a" -headers "$generated/headers" \
  -library "$core/target/aarch64-apple-ios-sim/release/libastra_ffi.a" -headers "$generated/headers" \
  -output "$generated/AstraFFIRust.xcframework"

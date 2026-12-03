#!/bin/sh
set -eu

android=$(cd "$(dirname "$0")/.." && pwd)
core=$(cd "$android/../../core" && pwd)
target_dir=${CARGO_TARGET_DIR:-$core/target}
out="$android/app/build/rust"
abis=${ASTRA_ABIS:-arm64-v8a armeabi-v7a x86_64}
: "${ANDROID_NDK_HOME:=${ANDROID_HOME:?set ANDROID_HOME or ANDROID_NDK_HOME}/ndk/30.0.16248370}"
export ANDROID_NDK_HOME

rm -rf "$out"
mkdir -p "$out/jniLibs" "$out/uniffi" "$out/host"

set --
for abi in $abis; do set -- "$@" -t "$abi"; done
(cd "$core" && cargo ndk "$@" --platform 29 -o "$out/jniLibs" build --locked --release -p astra-ffi --lib)

(cd "$core" && cargo build --locked -p astra-ffi --features bindgen)
cp "$target_dir/debug/libastra_ffi.so" "$out/host/"

first=$(set -- $abis; echo "$1")
printf '[defaults.bindings.kotlin]\nandroid = true\n' > "$out/uniffi.toml"
(cd "$core" && "$target_dir/debug/uniffi-bindgen" generate \
  --library "$out/jniLibs/$first/libastra_ffi.so" --language kotlin --no-format \
  --config "$out/uniffi.toml" --out-dir "$out/uniffi")

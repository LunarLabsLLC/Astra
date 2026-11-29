#!/bin/sh
set -eu

here=$(cd "$(dirname "$0")/.." && pwd)
core=$(cd "$here/../../core" && pwd)
: "${ANDROID_HOME:?}" "${CARGO_TARGET_DIR:?}"
ndk="$ANDROID_HOME/ndk/30.0.16248370"
bin="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin"
export CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER="$bin/x86_64-linux-android28-clang"
export CC_x86_64_linux_android="$bin/x86_64-linux-android28-clang"
export AR_x86_64_linux_android="$bin/llvm-ar"
export CARGO_TARGET_X86_64_LINUX_ANDROID_RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384"

library="$CARGO_TARGET_DIR/x86_64-linux-android/release/libastra_ffi.so"
rust="$here/build/rust"
cargo build --manifest-path "$core/Cargo.toml" --locked --release -p astra-ffi --target x86_64-linux-android
cargo build --manifest-path "$core/Cargo.toml" --locked --release -p astra-ffi --features bindgen --bin uniffi-bindgen
rm -rf "$rust"
mkdir -p "$rust/jniLibs/x86_64"
cp "$library" "$rust/jniLibs/x86_64/"
printf '[defaults.bindings.kotlin]\nandroid = true\n' > "$rust/uniffi-android.toml"
(cd "$core" && "$CARGO_TARGET_DIR/release/uniffi-bindgen" generate "$library" --language kotlin \
  --no-format --config "$rust/uniffi-android.toml" --out-dir "$rust/uniffi")
"$bin/llvm-readelf" -lW "$library" | grep LOAD

cd "$here"
gradle --no-daemon -q assembleDebug assembleDebugAndroidTest
ls -l build/outputs/apk/debug/*.apk build/outputs/apk/androidTest/debug/*.apk

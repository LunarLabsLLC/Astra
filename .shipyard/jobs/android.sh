#!/usr/bin/env bash
set -euo pipefail

export CARGO_TERM_COLOR=always RUSTUP_AUTO_INSTALL=0 DEBIAN_FRONTEND=noninteractive
if ! command -v unzip >/dev/null; then
  apt-get update -qq
  apt-get install -y -qq --no-install-recommends unzip
fi

channel="$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml)"
rustup toolchain install "$channel" --profile minimal \
  --target aarch64-linux-android,armv7-linux-androideabi,x86_64-linux-android
rustc --version

jdk=$(.shipyard/bin/fetch.sh "$TEMURIN_URL" "$TEMURIN_SHA256")
gradle=$(.shipyard/bin/fetch.sh "https://services.gradle.org/distributions/gradle-${GRADLE_VERSION}-bin.zip" "$GRADLE_SHA256")
tools=$(.shipyard/bin/fetch.sh "https://dl.google.com/android/repository/commandlinetools-linux-${ANDROID_CMDLINE_TOOLS_BUILD}_latest.zip" "$ANDROID_CMDLINE_TOOLS_SHA256")
mkdir -p /opt/jdk
tar -xzf "$jdk" -C /opt/jdk --strip-components=1
unzip -q "$gradle" -d /opt
export JAVA_HOME=/opt/jdk
export PATH="/opt/cargo-tools/bin:/opt/jdk/bin:/opt/gradle-${GRADLE_VERSION}/bin:$PATH"

export ANDROID_HOME=/opt/android-sdk
rm -rf /tmp/cmdline-tools "$ANDROID_HOME/cmdline-tools"
unzip -q "$tools" -d /tmp
mkdir -p "$ANDROID_HOME/cmdline-tools"
mv /tmp/cmdline-tools "$ANDROID_HOME/cmdline-tools/latest"
{ yes || true; } | "$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager" --licenses >/dev/null
"$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager" "ndk;$ANDROID_NDK_VERSION" >/dev/null

if ! cargo ndk --version 2>/dev/null | grep -q "$CARGO_NDK_VERSION"; then
  cargo install cargo-ndk --locked --version "$CARGO_NDK_VERSION" --root /opt/cargo-tools
fi

apps/android/scripts/build-core.sh
cd apps/android
gradle --no-daemon testDebugUnitTest assembleDebug

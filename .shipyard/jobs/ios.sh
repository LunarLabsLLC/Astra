#!/usr/bin/env bash
set -euo pipefail

decision=$(.shipyard/bin/changed.sh ios)
if [ "$decision" != run ]; then
  echo "no ios changes in this pull request, skipped"
  exit 0
fi

export PATH="$HOME/.cargo/bin:/opt/homebrew/bin:$PATH" RUSTUP_AUTO_INSTALL=0
channel="$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml)"
rustup toolchain install "$channel" --profile minimal --target aarch64-apple-ios --target aarch64-apple-ios-sim
rustc --version
xcodebuild -version

runner=$(printf '%s' "${SHIPYARD_WORKDIR:-${SHIPYARD_WORKSPACE:?}}" | shasum -a 256 | cut -c1-16)
cache="$HOME/Library/Caches/astra-ci/core-target-$runner"
echo "core target cache $cache"
mkdir -p "$cache"
ln -sfn "$cache" core/target

apps/ios/scripts/build-core.sh
apps/ios/scripts/test.sh

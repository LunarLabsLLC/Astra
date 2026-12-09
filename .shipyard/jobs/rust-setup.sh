#!/usr/bin/env bash
set -euo pipefail

export DEBIAN_FRONTEND=noninteractive
missing=()
for tool in python3 unzip jq; do
  command -v "$tool" >/dev/null || missing+=("$tool")
done
if [ "${#missing[@]}" -gt 0 ]; then
  apt-get update -qq
  apt-get install -y -qq --no-install-recommends "${missing[@]}"
fi

channel="$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml)"
rustup toolchain install "$channel" --profile minimal --component rustfmt,clippy
rustc --version

name="cargo-deny-${CARGO_DENY_VERSION}-x86_64-unknown-linux-musl"
archive=$(.shipyard/bin/fetch.sh "https://github.com/EmbarkStudios/cargo-deny/releases/download/${CARGO_DENY_VERSION}/$name.tar.gz" "$CARGO_DENY_SHA256")
tar -xzf "$archive" -C /tmp "$name/cargo-deny"
install -m 0755 "/tmp/$name/cargo-deny" /usr/local/bin/cargo-deny

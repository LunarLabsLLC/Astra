#!/usr/bin/env bash
set -euo pipefail

export CARGO_TERM_COLOR=always RUSTUP_AUTO_INSTALL=0
.shipyard/jobs/rust-setup.sh

jdk=$(.shipyard/bin/fetch.sh "$TEMURIN_URL" "$TEMURIN_SHA256")
gradle=$(.shipyard/bin/fetch.sh "https://services.gradle.org/distributions/gradle-${GRADLE_VERSION}-bin.zip" "$GRADLE_SHA256")
mkdir -p /opt/jdk
tar -xzf "$jdk" -C /opt/jdk --strip-components=1
unzip -q "$gradle" -d /opt
export JAVA_HOME=/opt/jdk
export PATH="/opt/jdk/bin:/opt/gradle-${GRADLE_VERSION}/bin:$PATH"

cd core
cargo fmt --all --check
cargo clippy --all-targets --locked -- -D warnings
cargo deny --locked --exclude astra-desktop check
cargo deny --locked --exclude astra-desktop --features astra-ffi/bindgen --config deny-bindgen.toml check
useradd --create-home --uid 1001 ci 2>/dev/null || true
chown -R ci: /w "${CARGO_HOME:-/usr/local/cargo}" "${RUSTUP_HOME:-/usr/local/rustup}"
runuser -u ci -- env "PATH=$PATH" "CARGO_HOME=${CARGO_HOME:-/usr/local/cargo}" "RUSTUP_HOME=${RUSTUP_HOME:-/usr/local/rustup}" CARGO_TERM_COLOR=always RUSTUP_AUTO_INSTALL=0 cargo test --locked
runuser -u ci -- env "PATH=$PATH" "CARGO_HOME=${CARGO_HOME:-/usr/local/cargo}" "RUSTUP_HOME=${RUSTUP_HOME:-/usr/local/rustup}" CARGO_TERM_COLOR=always RUSTUP_AUTO_INSTALL=0 cargo test --locked --features astra-crypto/xwing-writes
python3 -I ../spec/tools/check_vectors.py
cargo test -p astra-crypto --locked --test secret_types
cargo build --release --locked
cargo rustc -p astra-ffi --lib --release --locked --crate-type staticlib
cargo check --locked -p astra-fuzz --bins
(cd crates/astra-ffi/kotlin && gradle --no-daemon test)

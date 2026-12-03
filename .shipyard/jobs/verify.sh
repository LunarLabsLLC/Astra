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
cargo fmt --all --check --manifest-path fuzz/Cargo.toml
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo deny --locked check
cargo deny --locked --features astra-ffi/bindgen --config deny-bindgen.toml check
cargo test --workspace --locked
python3 -I ../spec/tools/check_vectors.py
cargo test -p astra-crypto --locked --test secret_types
cargo build --workspace --release --locked
cargo rustc -p astra-ffi --lib --release --locked --crate-type staticlib
cargo check --locked --manifest-path fuzz/Cargo.toml --bins --target-dir target
(cd crates/astra-ffi/kotlin && gradle --no-daemon test)

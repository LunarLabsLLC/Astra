#!/usr/bin/env bash
set -euo pipefail

seconds="${FUZZ_SECONDS:?}"
if [ "${SHIPYARD_EVENT:?}" = schedule ] && [ "$(date -u +%u)" = 6 ]; then
  seconds="${FUZZ_LONG_SECONDS:?}"
fi
export CARGO_TERM_COLOR=always RUSTUP_AUTO_INSTALL=0
target=x86_64-unknown-linux-gnu
.shipyard/jobs/rust-setup.sh
rustup toolchain install "$FUZZ_TOOLCHAIN" --profile minimal
rustc +"$FUZZ_TOOLCHAIN" --version
archive=$(.shipyard/bin/fetch.sh "https://github.com/rust-fuzz/cargo-fuzz/releases/download/${CARGO_FUZZ_VERSION}/cargo-fuzz-${CARGO_FUZZ_VERSION}-x86_64-unknown-linux-musl.tar.gz" "$CARGO_FUZZ_SHA256")
tar -xzf "$archive" -C /usr/local/bin cargo-fuzz

cd core/fuzz
cargo deny --locked --config ../deny.toml check
cargo +"$FUZZ_TOOLCHAIN" fuzz build --target "$target"
failed=""
mkdir -p artifacts
for name in $(cargo +"$FUZZ_TOOLCHAIN" fuzz list); do
  mkdir -p "corpus/$name"
  if ! cargo +"$FUZZ_TOOLCHAIN" fuzz run --target "$target" "$name" "corpus/$name" "seeds/$name" -- -max_total_time="$seconds" -rss_limit_mb=2048; then
    failed="$failed $name"
  fi
done
echo "${failed:-passed}" > artifacts/result
if [ -z "$failed" ]; then
  date -u +%s > corpus/.last-pass
fi

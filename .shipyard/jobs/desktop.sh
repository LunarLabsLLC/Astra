#!/usr/bin/env bash
set -euo pipefail

export CARGO_TERM_COLOR=always RUSTUP_AUTO_INSTALL=0 DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends \
  libwebkit2gtk-4.1-dev libayatana-appindicator3-dev librsvg2-dev \
  xvfb x11-utils dbus gnome-keyring libglib2.0-bin python3-gi gir1.2-gtk-3.0
.shipyard/jobs/rust-setup.sh

scratch=/tmp/ci
mkdir -p "$scratch"
cd apps/desktop/src-tauri
out=../../../core/target

cargo fmt --all --check
cargo clippy --all-targets --locked -- -D warnings
cargo clippy --all-targets --locked --features e2e -- -D warnings
cargo deny --locked check
cargo test --locked

(
  root="$scratch/anchor-bus"
  mkdir -p "$root/run" "$root/data" "$root/home"
  chmod 700 "$root/run"
  cat > "$root/bus.conf" <<CONF
<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>unix:dir=$root/run</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
</busconfig>
CONF
  dbus-daemon --config-file="$root/bus.conf" --nofork --print-address=1 > "$root/address" &
  echo $! > "$root/dbus.pid"
  cleanup() {
    if [ -f "$root/keyring.pid" ]; then kill "$(cat "$root/keyring.pid")" 2>/dev/null || true; fi
    if [ -f "$root/dbus.pid" ]; then kill "$(cat "$root/dbus.pid")" 2>/dev/null || true; fi
  }
  trap cleanup EXIT
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    if [ -s "$root/address" ]; then
      break
    fi
    sleep 0.2
  done
  DBUS_SESSION_BUS_ADDRESS="$(head -n 1 "$root/address")"
  export DBUS_SESSION_BUS_ADDRESS
  export XDG_RUNTIME_DIR="$root/run"
  export XDG_DATA_HOME="$root/data"
  export HOME="$root/home"
  export ASTRA_ANCHOR_BUS=1
  printf '%s' "anchor-bus-only" | gnome-keyring-daemon --foreground --unlock --components=secrets >"$root/keyring.out" &
  echo $! > "$root/keyring.pid"
  ready=0
  for _ in $(seq 1 20); do
    if gdbus introspect --session --dest org.freedesktop.secrets --object-path /org/freedesktop/secrets >/dev/null 2>&1; then
      ready=1
      break
    fi
    sleep 0.5
  done
  if [ "$ready" -ne 1 ]; then
    echo "the private Secret Service did not appear" >&2
    exit 1
  fi
  cargo test --locked platform::linux::keyring::tests::a_secret_service_anchor_round_trips -- --exact 2>&1 | tee "$root/test.out"
  grep -q "1 passed; 0 failed" "$root/test.out"
)

cargo build --release --locked
if grep -aq -e ASTRA_E2E -e e2e_report "$out/release/astra-desktop"; then
  echo "the release binary contains the e2e feature" >&2
  exit 1
fi
refusal=$(cargo build --release --locked --features e2e 2>&1 || true)
if ! grep -q "the e2e feature is for debug test builds only" <<<"$refusal"; then
  echo "a release build with the e2e feature must refuse to compile" >&2
  exit 1
fi

cargo build --locked --features e2e
python3 -I ../tests/e2e/run.py --app "$out/debug/astra-desktop" --out "$scratch/e2e" --scratch "$scratch"
python3 -I ../tests/e2e/run.py --app "$out/debug/astra-desktop" --out "$scratch/e2e" --scratch "$scratch" --keyring --long
python3 -I ../tests/e2e/run.py --app "$out/debug/astra-desktop" --out "$scratch/e2e" --scratch "$scratch" --skipped

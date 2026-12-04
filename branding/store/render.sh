#!/bin/sh
set -eu
cd "$(dirname "$0")"
root=$(cd ../.. && pwd)
out="$(pwd)/output"
port=${ASTRA_RENDER_PORT:-8765}
base="http://127.0.0.1:$port/branding/store"
s="-s=astra-store"

python3 -m http.server "$port" --bind 127.0.0.1 --directory "$root" >/dev/null 2>&1 &
server=$!
trap 'kill $server; playwright-cli $s close >/dev/null 2>&1 || true' EXIT
sleep 1

shoot() {
  playwright-cli $s resize "$1" "$2" >/dev/null
  playwright-cli $s goto "$base/$3" >/dev/null
  playwright-cli $s run-code "async page => { await page.waitForSelector('body[data-ready]', { state: 'attached' }) }" >/dev/null
  playwright-cli $s screenshot --filename="$4" >/dev/null
  echo "$4"
}

mkdir -p "$out/app-store" "$out/google-play"
playwright-cli $s open ${PLAYWRIGHT_CLI_CONFIG:+--config="$PLAYWRIGHT_CLI_CONFIG"} >/dev/null
n=1
for f in ${ASTRA_FRAMES:-codes add import detail locked sync}; do
  shoot 1320 2868 "store.html?platform=ios&frame=$f&size=1320x2868" "$out/app-store/0$n-$f-1320x2868.png"
  shoot 1080 2160 "store.html?platform=android&frame=$f&size=1080x2160&phone=69" "$out/google-play/0$n-$f-1080x2160.png"
  n=$((n + 1))
done
shoot 1024 500 "feature-graphic.html" "$out/google-play/feature-graphic-1024x500.png"
shoot 512 512 "icon.html" "$out/google-play/icon-512.png"

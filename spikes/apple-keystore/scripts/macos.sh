#!/bin/sh
set -u

here=$(cd "$(dirname "$0")/.." && pwd)
spike="${ASTRA_SPIKE_HOME:-$HOME/astra-spike}"
bin="$here/build/keystore-spike"
work="$here/build/work"
evidence="${1:-$here/evidence}"
policies="privateKeyUsage userPresence biometryCurrentSet biometryAny devicePasscode biometryCurrentSetOrPasscode biometryAnyOrPasscode"
rm -rf "$work"
mkdir -p "$work" "$evidence"

run() {
  echo "\$ $*" | sed "s|$here|.|g; s|$spike|~/astra-spike|g"
  { perl -e 'alarm 30; exec @ARGV' "$@" 2>&1; echo "exit=$?"; } | sed "s|$here|.|g; s|$spike|~/astra-spike|g"
}

screen_locked() {
  ioreg -n Root -d1 -a | plutil -extract IOConsoleUsers.0.CGSSessionScreenIsLocked raw -o - - 2>/dev/null
}

{
  echo "console screen locked: $(screen_locked)"
  run "$bin" auth-state
  run "$bin" vector "$spike/core-pr4/spec/vectors/crypto/device-agreement.json"
  for class in whenUnlocked afterFirstUnlock; do
    export SPIKE_ACCESSIBLE=$class
    run "$bin" se-create privateKeyUsage "$work/$class.blob"
    [ -f "$work/$class.blob" ] && run "$bin" se-agree privateKeyUsage "$work/$class.blob"
  done
  export SPIKE_ACCESSIBLE=afterFirstUnlock
  run "$bin" store-create "$work/vault.sqlite" "$work/store.blob"
  run "$bin" store-unlock "$work/vault.sqlite" "$work/store.blob"
} > "$evidence/01-macos-secure-enclave.txt"

{
  echo "console screen locked: $(screen_locked)"
  for class in afterFirstUnlock whenUnlocked; do
    export SPIKE_ACCESSIBLE=$class
    for policy in $policies; do
      blob="$work/$class-$policy.blob"
      run "$bin" se-create "$policy" "$blob" silent
      [ -f "$blob" ] || run "$bin" se-create "$policy" "$blob" interactive
      [ -f "$blob" ] && run "$bin" se-agree "$policy" "$blob" silent
    done
  done
} > "$evidence/02-macos-access-control.txt"

{
  for class in whenUnlocked afterFirstUnlock; do
    SPIKE_ACCESSIBLE=$class run "$bin" keychain
  done
  mkdir -p "$work/entitled"
  cp "$bin" "$work/entitled/keystore-spike"
  plutil -create xml1 "$work/entitled/ent.plist"
  plutil -insert keychain-access-groups -array "$work/entitled/ent.plist"
  plutil -insert keychain-access-groups.0 -string spike.gg.scala.astra "$work/entitled/ent.plist"
  run codesign -f -s - --entitlements "$work/entitled/ent.plist" "$work/entitled/keystore-spike"
  run "$work/entitled/keystore-spike" keychain
} > "$evidence/03-macos-keychain.txt"

rm -rf "$work"

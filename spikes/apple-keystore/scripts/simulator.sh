#!/bin/sh
set -eu

here=$(cd "$(dirname "$0")/.." && pwd)
device="$1"
signing="CODE_SIGN_IDENTITY=- CODE_SIGN_STYLE=Manual DEVELOPMENT_TEAM="
filter='^PROBE |Test Case .*(passed|failed)|\*\* TEST|error:'

cd "$here"
xcodebuild test -scheme AppleKeystoreSpike -destination "platform=iOS Simulator,id=$device" \
  -derivedDataPath "$here/build/derived-package" $signing 2>&1 | grep -E "$filter"

cd "$here/Host"
xcodebuild test -project ProbeHost.xcodeproj -scheme ProbeHost -destination "platform=iOS Simulator,id=$device" \
  -derivedDataPath "$here/build/derived-host" $signing 2>&1 | grep -E "$filter"

app="$here/build/derived-host/Build/Products/Debug-iphonesimulator/ProbeHost.app"
codesign -dv "$app" 2>&1 | grep -E '^(Signature|TeamIdentifier|CodeDirectory)'
ls "$app" | grep -q mobileprovision && echo "embedded profile: yes" || echo "embedded profile: none"
xcent=$(find "$here/build/derived-host" -name 'ProbeHost.app-Simulated.xcent' | head -1)
echo "simulated entitlement keys:"
plutil -p "$xcent" | sed -n 's/^ *\("[^"]*"\) =>.*/  \1/p'

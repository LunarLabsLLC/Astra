#!/bin/sh
set -eu

ios=$(cd "$(dirname "$0")/.." && pwd)
build="$ios/build"
device="${ASTRA_DEVICE:-iPhone 17}"
mkdir -p "$build"

udid=$(xcrun simctl create "Astra Tests" "$device")
cleanup() {
  xcrun simctl shutdown "$udid" >/dev/null 2>&1 || true
  xcrun simctl delete "$udid"
}
trap cleanup EXIT INT TERM

xcrun simctl boot "$udid"
xcrun simctl bootstatus "$udid" -b >/dev/null
xcrun simctl spawn "$udid" notifyutil -s com.apple.BiometricKit.enrollmentChanged 1
xcrun simctl spawn "$udid" notifyutil -p com.apple.BiometricKit.enrollmentChanged

run() {
  xcodebuild test -project "$ios/Astra.xcodeproj" -scheme Astra -destination "id=$udid" \
    -derivedDataPath "$build/DerivedData" "$@"
}

rm -rf "$build/tests.xcresult"
run -resultBundlePath "$build/tests.xcresult" \
  -only-testing:AstraTests \
  -only-testing:AstraCoreTests \
  -only-testing:AstraAddTests \
  -only-testing:AstraCodesTests \
  -only-testing:AstraUITests/AstraUITests/testCreateAddCopyLockAndUnlock \
  -only-testing:AstraUITests/AstraUITests/testSyncSetupRequiresInviteAndHTTPS \
  -only-testing:AstraUITests/AstraUITests/testSyncHidesVaultActionsButKeepsFoldersAvailable \
  -only-testing:AstraUITests/AstraUITests/testImportShowsProgressThenImported \
  -only-testing:AstraUITests/AstraUITests/testLeavingReviewAndLockingDuringImportClearsTheFlow \
  -only-testing:AstraUITests/AstraUITests/testRevokeADeviceFromTheList

if [ "${1:-}" = "--screenshots" ]; then
  for appearance in light dark; do
    xcrun simctl ui "$udid" appearance "$appearance"
    rm -rf "$build/tour-$appearance.xcresult" "$build/screenshots/$appearance"
    mkdir -p "$build/screenshots/$appearance"
    TEST_RUNNER_ASTRA_APPEARANCE="$appearance" run -resultBundlePath "$build/tour-$appearance.xcresult" \
      -only-testing:AstraUITests/AstraUITests/testScreenshotTour \
      -only-testing:AstraUITests/AstraUITests/testImportShowsProgressThenImported \
      -only-testing:AstraUITests/AstraUITests/testDevicesScreenshotTour
    xcrun xcresulttool export attachments --path "$build/tour-$appearance.xcresult" \
      --output-path "$build/screenshots/$appearance"
  done
fi

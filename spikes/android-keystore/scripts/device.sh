#!/bin/sh
set -eu

here=$(cd "$(dirname "$0")/.." && pwd)
: "${ANDROID_HOME:?}" "${SPIKE_SCRATCH:?}"
export HOME="$SPIKE_SCRATCH/home"
export ANDROID_USER_HOME="$SPIKE_SCRATCH/android-user"
export ANDROID_EMULATOR_HOME="$ANDROID_USER_HOME"
export ANDROID_AVD_HOME="${SPIKE_AVD_HOME:-$SPIKE_SCRATCH/avd}"
export ANDROID_ADB_SERVER_PORT=5137
export QT_QPA_PLATFORM=offscreen
unset DISPLAY WAYLAND_DISPLAY
mkdir -p "$HOME" "$ANDROID_AVD_HOME"

avd=astra-keystore-spike
serial=emulator-5654
adb="$ANDROID_HOME/platform-tools/adb -s $serial"
evidence="$here/evidence"
test_package=gg.scala.astra.spike.test

case "$1" in
boot)
  echo no | "$ANDROID_HOME/cmdline-tools/latest/bin/avdmanager" create avd --force -n "$avd" \
    -k "system-images;android-35;default;x86_64" -d pixel_6 -p "$ANDROID_AVD_HOME/$avd.avd"
  sed -i -e '/^hw.ramSize=/d' -e '/^hw.cpu.ncore=/d' -e '/^disk.dataPartition.size=/d' -e '/^hw.keyboard=/d' "$ANDROID_AVD_HOME/$avd.avd/config.ini"
  printf 'hw.ramSize=2048\nhw.cpu.ncore=2\ndisk.dataPartition.size=2G\nhw.keyboard=yes\n' >> "$ANDROID_AVD_HOME/$avd.avd/config.ini"
  nohup "$ANDROID_HOME/emulator/emulator" -avd "$avd" -port 5654 -no-window -no-audio -no-boot-anim \
    -no-snapshot -no-metrics -gpu swiftshader_indirect > "$SPIKE_SCRATCH/emulator.log" 2>&1 &
  "$ANDROID_HOME/platform-tools/adb" start-server
  $adb wait-for-device
  until [ "$($adb shell getprop sys.boot_completed | tr -d '\r')" = 1 ]; do sleep 2; done
  $adb shell svc power stayon true
  $adb shell settings put system screen_off_timeout 1800000
  $adb shell input keyevent 82
  ;;
install)
  $adb install -r "$here/build/outputs/apk/debug/android-keystore-spike-debug.apk"
  $adb install -r "$here/build/outputs/apk/androidTest/debug/android-keystore-spike-debug-androidTest.apk"
  ;;
phase)
  $adb logcat -c
  $adb shell am instrument -w -e class "gg.scala.astra.spike.KeystoreSpikeTest#$2" \
    "$test_package/androidx.test.runner.AndroidJUnitRunner" > "$SPIKE_SCRATCH/$2.instrument.txt" 2>&1 || true
  {
    echo "# $2"
    $adb logcat -d -v time -s AstraSpike:I | sed -n 's/^[0-9-]* \([0-9:.]*\) I\/AstraSpike( *[0-9]*): /\1 /p'
    echo
    grep -E '^(OK|FAILURES|Tests run|INSTRUMENTATION_CODE)' "$SPIKE_SCRATCH/$2.instrument.txt" || true
    grep -A3 -E '^[0-9]+\) ' "$SPIKE_SCRATCH/$2.instrument.txt" | head -20 || true
  } > "$evidence/$2.txt"
  cat "$evidence/$2.txt"
  ;;
shell)
  shift
  $adb shell "$@"
  ;;
emu)
  shift
  $adb emu "$@"
  ;;
stop)
  $adb emu kill || true
  sleep 5
  "$ANDROID_HOME/platform-tools/adb" kill-server || true
  "$ANDROID_HOME/cmdline-tools/latest/bin/avdmanager" delete avd -n "$avd" || true
  rm -rf "$ANDROID_AVD_HOME"
  ;;
esac

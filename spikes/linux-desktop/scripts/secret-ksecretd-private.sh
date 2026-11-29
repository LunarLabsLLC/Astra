#!/bin/sh
set -u
bin="$1"
root="$2"
mkdir -p "$root/data" "$root/run" "$root/config"
chmod 700 "$root/run"
export XDG_DATA_HOME="$root/data" XDG_RUNTIME_DIR_SPIKE="$root/run" XDG_CONFIG_HOME="$root/config"
dbus-update-activation-environment XDG_DATA_HOME XDG_CONFIG_HOME WAYLAND_DISPLAY QT_QPA_PLATFORM=wayland
/usr/bin/ksecretd > "$root/ksecretd.log" 2>&1 &
kpid=$!
sleep 2
echo "owner of org.freedesktop.secrets: $(busctl --user status org.freedesktop.secrets 2>/dev/null | grep -E '^(PID|Comm)=' | tr '\n' ' ')"
timeout 40 "$bin" secret native
status=$?
echo "wallet files: $(ls "$XDG_DATA_HOME/kwalletd" 2>/dev/null)"
kill "$kpid"
exit $status

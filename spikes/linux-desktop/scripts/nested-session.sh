#!/bin/sh
set -eu
state="$1"
mkdir -p "$state"
exec env -u DISPLAY -u WAYLAND_DISPLAY XDG_CURRENT_DESKTOP=KDE dbus-run-session -- sh -c '
echo "$DBUS_SESSION_BUS_ADDRESS" > "$0/bus"
dbus-update-activation-environment WAYLAND_DISPLAY=astra-spike-wl XDG_CURRENT_DESKTOP=KDE QT_QPA_PLATFORM=wayland QT_LINUX_ACCESSIBILITY_ALWAYS_ON=1 XDG_SESSION_TYPE=wayland
exec kwin_wayland --virtual --no-lockscreen --no-kactivities --socket astra-spike-wl --width 1280 --height 800
' "$state"

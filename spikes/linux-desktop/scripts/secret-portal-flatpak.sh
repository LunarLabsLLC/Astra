#!/bin/sh
set -u
appdir="$1"
root="$2"
real_data="${XDG_DATA_HOME:-$HOME/.local/share}"
real_run="$XDG_RUNTIME_DIR"
mkdir -p "$root/data" "$root/run" "$root/config"
chmod 700 "$root/run"
mkdir -p "$root/config/xdg-desktop-portal"
printf '[preferred]\ndefault=gtk\norg.freedesktop.impl.portal.Secret=gnome-keyring\n' > "$root/config/xdg-desktop-portal/portals.conf"
export XDG_DATA_HOME="$root/data" XDG_CONFIG_HOME="$root/config" XDG_CURRENT_DESKTOP=GNOME
dbus-update-activation-environment XDG_DATA_HOME XDG_CONFIG_HOME XDG_CURRENT_DESKTOP
export XDG_RUNTIME_DIR="$root/run"
printf '%s' "spike-only-password" | gnome-keyring-daemon --unlock --components=secrets --daemonize > /dev/null
sleep 1
echo "secret owner: $(busctl --user status org.freedesktop.secrets 2>/dev/null | grep -E '^Comm=')"
for run in cold warm; do
  echo "sandbox run: $run portal"
  XDG_DATA_HOME="$real_data" XDG_RUNTIME_DIR="$real_run" flatpak build --die-with-parent --socket=session-bus "$appdir" /app/bin/astra-linux-spike secret portal
  status=$?
done
echo "portal secret impl owner: $(busctl --user status org.freedesktop.impl.portal.Secret 2>/dev/null | grep -E '^Comm=')"
pid=$(busctl --user status org.freedesktop.secrets 2>/dev/null | sed -n 's/^PID=//p')
[ -n "$pid" ] && kill "$pid"
exit $status

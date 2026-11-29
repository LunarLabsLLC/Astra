#!/bin/sh
set -u
bin="$1"
root="$2"
mkdir -p "$root/data" "$root/run" "$root/config"
chmod 700 "$root/run"
export XDG_DATA_HOME="$root/data" XDG_RUNTIME_DIR="$root/run" XDG_CONFIG_HOME="$root/config"
printf '%s' "spike-only-password" | gnome-keyring-daemon --unlock --components=secrets --daemonize > "$root/gkd.env"
sleep 1
echo "owner of org.freedesktop.secrets: $(busctl --user status org.freedesktop.secrets 2>/dev/null | grep -E '^(PID|Comm)=' | tr '\n' ' ')"
echo "keyring dir: $(ls "$XDG_DATA_HOME/keyrings")"
"$bin" secret native
status=$?
pid=$(busctl --user status org.freedesktop.secrets 2>/dev/null | sed -n 's/^PID=//p')
[ -n "$pid" ] && kill "$pid"
exit $status

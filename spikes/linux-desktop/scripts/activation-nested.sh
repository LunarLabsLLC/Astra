#!/bin/sh
set -u
bin="$1"
here="$(dirname "$(readlink -f "$0")")"
SPIKE_NO_TRAY=1 SPIKE_QUICK_AT_MS=6000 SPIKE_EXIT_AT_MS=17000 "$bin" &
app=$!
sleep 3
kdialog --title "Other app" --msgbox "Other app has focus" > /dev/null 2>&1 &
other=$!
sleep 2
"$here/kwin-windows.sh" t=5-other-app-opened
sleep 3.5
"$here/kwin-windows.sh" t=9-quick-search-opened
"$bin" --second-instance
echo "second instance exit=$?"
sleep 1.5
"$here/kwin-windows.sh" t=12-after-second-instance
wait "$app"
kill "$other" 2>/dev/null
true

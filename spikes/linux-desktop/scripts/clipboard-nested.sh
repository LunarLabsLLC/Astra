#!/bin/sh
set -u
bin="$1"
mode="$2"
out="$3"
here="$(dirname "$(readlink -f "$0")")"
SPIKE_NO_TRAY=1 SPIKE_COPY="h:SPIKEMARKER424242" SPIKE_COPY_DELAY_MS=3000 SPIKE_CLEAR_SECS=8 SPIKE_EXIT_AT_MS=16000 "$bin" > "$out.app" 2>/dev/null &
app=$!
sleep 4.5
{
  echo "t=4.5 types:"; wl-paste --list-types
  echo "t=4.5 text: $(wl-paste --no-newline)"
  echo "t=4.5 hint: $(wl-paste --no-newline --type x-kde-passwordManagerHint)"
} >> "$out"
kdialog --title "Other app" --msgbox "Other app has focus" > /dev/null 2>&1 &
other=$!
sleep 1.5
"$here/kwin-windows.sh" > /dev/null
if [ "$mode" = "other-copies" ]; then
  wl-copy "OTHERAPPTEXT"
  echo "t=6 other client copied OTHERAPPTEXT" >> "$out"
fi
sleep 7
{
  echo "t=13 types after clear deadline:"; wl-paste --list-types 2>&1
  echo "t=13 text: $(wl-paste --no-newline 2>&1)"
} >> "$out"
"$here/kwin-windows.sh" > /dev/null
wait "$app"
kill "$other" 2>/dev/null
wl-copy --clear 2>/dev/null
true

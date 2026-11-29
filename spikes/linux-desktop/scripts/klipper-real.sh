#!/bin/sh
set -u
bin="$1"
here="$(dirname "$(readlink -f "$0")")"
tag=$(od -An -N4 -tx4 /dev/urandom | tr -d ' ')
hinted="SPIKEHINTED$tag"
plain="SPIKEPLAIN$tag"
count() { qdbus6 org.kde.klipper /klipper org.kde.klipper.klipper.getClipboardHistoryMenu | grep -c "$1"; }
current() { wl-paste --no-newline 2>/dev/null | grep -c "$1"; }
SPIKE_NO_TRAY=1 SPIKE_COPY="h:$hinted,p:$plain" SPIKE_COPY_DELAY_MS=2500 SPIKE_COPY_GAP_MS=2500 SPIKE_CLEAR_SECS=6 SPIKE_QUICK_AT_MS=6500 SPIKE_EXIT_AT_MS=12500 "$bin" &
app=$!
sleep 3.5
echo "t=3.5 after hinted copy: klipper_history_hits_hinted=$(count "$hinted") clipboard_now_hinted=$(current "$hinted")"
sleep 2.5
echo "t=6 after plain copy: klipper_history_hits_hinted=$(count "$hinted") klipper_history_hits_plain=$(count "$plain") clipboard_now_plain=$(current "$plain")"
sleep 2
"$here/kwin-windows.sh" t=8-real-desktop
sleep 3
echo "t=11 after clear deadline: clipboard_now_hinted=$(current "$hinted") clipboard_now_plain=$(current "$plain") klipper_history_hits_plain=$(count "$plain") klipper_history_hits_hinted=$(count "$hinted")"
wait "$app"

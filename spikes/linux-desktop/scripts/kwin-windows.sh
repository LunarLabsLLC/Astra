#!/bin/sh
set -eu
script="$(dirname "$(readlink -f "$0")")/kwin-windows.js"
name="astra-spike-dump-$$"
since=$(date +%s.%N)
id=$(qdbus6 org.kde.KWin /Scripting org.kde.kwin.Scripting.loadScript "$script" "$name")
qdbus6 org.kde.KWin "/Scripting/Script$id" org.kde.kwin.Script.run
sleep 1
qdbus6 org.kde.KWin /Scripting org.kde.kwin.Scripting.unloadScript "$name" > /dev/null
journalctl --user --since "@$since" -o cat | grep '^KWINWIN' | sed "s/^KWINWIN /${1:-} /"

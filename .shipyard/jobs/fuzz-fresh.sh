#!/usr/bin/env bash
set -euo pipefail

stamp=core/fuzz/corpus/.last-pass
if [ ! -s "$stamp" ]; then
  echo "no passing fuzz run recorded in the corpus volume; start the fuzz job by hand" >&2
  exit 1
fi
age=$(( $(date -u +%s) - $(cat "$stamp") ))
echo "last passing fuzz run $(( age / 3600 )) hours ago"
if [ "$age" -gt $(( 3 * 86400 )) ]; then
  echo "the last passing fuzz run is older than 3 days" >&2
  exit 1
fi

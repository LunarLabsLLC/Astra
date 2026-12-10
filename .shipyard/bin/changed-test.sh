#!/usr/bin/env bash
set -euo pipefail

changed=$(cd "$(dirname "$0")" && pwd)/changed.sh
repo=$(mktemp -d)
trap 'rm -rf "$repo"' EXIT
cd "$repo"
git init -q -b main
git config user.email ci@example.invalid
git config user.name ci
mkdir -p core/tests apps/desktop
echo test > core/tests/regression.rs
echo doc > core/README.md
echo doc > apps/desktop/README.md
echo doc > README.md
git add -A
git commit -qm base
git update-ref refs/remotes/origin/main HEAD

expect() {
  local area=$1 want=$2 got
  got=$(SHIPYARD_GIT_REF=pull/1 "$changed" "$area")
  if [ "$got" != "$want" ]; then
    echo "changed.sh $area after '$3': expected $want, got $got" >&2
    exit 1
  fi
}

git checkout -qb moved
mkdir -p spikes
git mv core/tests/regression.rs spikes/regression.rs
git commit -qm move
expect verify run "moving a core file to spikes/"

git checkout -q main
git checkout -qb core-doc
echo changed > core/README.md
git commit -qam doc
expect verify run "changing a markdown file in core/"

git checkout -q main
git checkout -qb app-doc
echo changed > apps/desktop/README.md
git commit -qam doc
expect desktop run "changing a markdown file in apps/desktop/"

git checkout -q main
git checkout -qb root-doc
echo changed > README.md
git commit -qam doc
expect verify skip "changing a root markdown file"
echo "changed.sh path filter checks passed"

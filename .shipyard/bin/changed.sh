#!/usr/bin/env bash
set -euo pipefail

area="$1"
case "$area" in
  verify | desktop | ios | android) ;;
  *) echo "unknown area: $area" >&2; exit 2 ;;
esac

case "${SHIPYARD_GIT_REF:?}" in
  refs/heads/* | refs/tags/*) echo run; exit 0 ;;
esac

base=$(git merge-base origin/main HEAD)
verify=skip
desktop=skip
ios=skip
android=skip
while IFS= read -r file; do
  case "$file" in
    "" | assets/* | spikes/* | .claude/*) ;;
    apps/ios/*) ios=run ;;
    apps/desktop/*) desktop=run ;;
    apps/android/*) android=run ;;
    core/fuzz/* | spec/* | .github/* | renovate.json | lefthook.yml | .commitlintrc.json | cliff.toml | .releaserc.json | trivy.yaml | .trivyignore.yaml | .syft.yaml | .gitleaks.toml | .gitignore) verify=run ;;
    core/* | .shipyard/*) verify=run; desktop=run; ios=run; android=run ;;
    *.md) ;;
    *) verify=run; desktop=run; ios=run; android=run ;;
  esac
done < <(git diff --no-renames --name-only "$base" HEAD)

case "$area" in
  verify) echo "$verify" ;;
  desktop) echo "$desktop" ;;
  ios) echo "$ios" ;;
  android) echo "$android" ;;
esac

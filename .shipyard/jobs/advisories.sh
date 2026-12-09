#!/usr/bin/env bash
set -euo pipefail

: "${ASTRA_CI_GITHUB_WRITE_TOKEN:?the Shipyard project secret ASTRA_CI_GITHUB_WRITE_TOKEN is not set}"
export CARGO_TERM_COLOR=never RUSTUP_AUTO_INSTALL=0 GH_TOKEN="$ASTRA_CI_GITHUB_WRITE_TOKEN"
repo=ScalaStudios/Astra
prefix=chore/deps-advisories-
.shipyard/jobs/rust-setup.sh
archive=$(.shipyard/bin/fetch.sh "https://github.com/cli/cli/releases/download/v${GH_VERSION}/gh_${GH_VERSION}_linux_amd64.tar.gz" "$GH_SHA256")
tar -xzf "$archive" -C /usr/local/bin --strip-components=2 "gh_${GH_VERSION}_linux_amd64/bin/gh"

open=$(gh pr list --repo "$repo" --state open --json headRefName --jq ".[].headRefName | select(startswith(\"$prefix\"))")
if [ -n "$open" ]; then
  echo "advisory update pull request already open on $open, skipped"
  exit 0
fi

scan() {
  local log found status=0
  log=$(mktemp)
  (cd "$1" && shift && cargo deny --locked --format json "$@" check advisories) 2>"$log" || status=$?
  found=$(grep '^{' "$log" | jq -r 'select(.type == "diagnostic" and .fields.severity == "error" and .fields.advisory != null) | .fields.graphs[]?.Krate | "\(.name)@\(.version)"' || true)
  if [ "$status" != 0 ] && [ -z "$found" ]; then
    cat "$log" >&2
    echo "cargo deny failed without reporting an advisory" >&2
    return 1
  fi
  [ -z "$found" ] || printf '%s\n' "$found"
}

crates=$( { scan core --exclude astra-desktop; scan apps/desktop/src-tauri; } | sort -u)
if [ -z "$crates" ]; then
  echo "no crates with RUSTSEC advisories"
  exit 0
fi
echo "crates with RUSTSEC advisories:" $crates

versions() { grep -A1 '^name = ' core/Cargo.lock; }
before=$(versions)
updates=$(mktemp)
for crate in $crates; do
  (cd core && cargo update -p "$crate") 2>>"$updates" || echo "cargo update -p $crate failed" >>"$updates"
done
cat "$updates"
(cd core && cargo metadata --locked --format-version 1 >/dev/null)
if [ "$(versions)" = "$before" ]; then
  echo "no semver-compatible fix for these advisories, nothing to open"
  exit 0
fi

branch="$prefix$(date -u +%F)"
title="chore(deps): update crates with rustsec advisories"
body=$(printf 'Nightly advisory update from Shipyard.\n\nCrates with RUSTSEC advisories:\n\n%s\n\ncargo update:\n\n```\n%s\n```\n' "$(printf -- '- `%s`\n' $crates)" "$(grep -v -e '^ *Locking' -e '^ *Adding' -e 'crates.io index' -e '^note:' -e '^$' "$updates" || true)")
auth=$(printf 'x-access-token:%s' "$ASTRA_CI_GITHUB_WRITE_TOKEN" | base64 | tr -d '\n')
git -c user.name=ohemilyy -c user.email=luna@pawful.dev commit -q -m "$title" -- core/Cargo.lock
git -c http.https://github.com/.extraheader="Authorization: Basic $auth" push -q "https://github.com/$repo.git" "HEAD:refs/heads/$branch"
gh pr create --repo "$repo" --base main --head "$branch" --title "$title" --body "$body"

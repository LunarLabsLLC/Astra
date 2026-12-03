#!/usr/bin/env bash
set -euo pipefail

case "$SHIPYARD_GIT_REF" in
  refs/heads/* | refs/tags/*) echo "not a pull request, skipped"; exit 0 ;;
esac

npm ci --prefix .github/node --ignore-scripts --no-audit --no-fund
title=$(node --input-type=module -e '
const ref = process.env.SHIPYARD_GIT_REF;
const url = `https://api.github.com/repos/ScalaStudios/Astra/pulls?state=open&head=ScalaStudios:${encodeURIComponent(ref)}`;
const res = await fetch(url, { headers: { authorization: `Bearer ${process.env.ASTRA_CI_GITHUB_TOKEN}`, accept: "application/vnd.github+json" } });
if (!res.ok) throw new Error(`GitHub API ${res.status}`);
const pulls = await res.json();
if (pulls.length !== 1) throw new Error(`expected one open pull request for ${ref}, found ${pulls.length}`);
process.stdout.write(pulls[0].title);
')
printf '%s\n' "$title" | .github/node/node_modules/.bin/commitlint
.github/node/node_modules/.bin/commitlint --from origin/main --to HEAD

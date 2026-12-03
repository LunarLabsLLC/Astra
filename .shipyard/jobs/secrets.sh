#!/usr/bin/env bash
set -euo pipefail

archive=$(.shipyard/bin/fetch.sh "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" "$GITLEAKS_SHA256")
tar -xzf "$archive" -C /usr/local/bin gitleaks
gitleaks git --redact --no-banner .

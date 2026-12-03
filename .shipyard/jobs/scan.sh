#!/usr/bin/env bash
set -euo pipefail

archive=$(.shipyard/bin/fetch.sh "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" "$TRIVY_SHA256")
tar -xzf "$archive" -C /usr/local/bin trivy
archive=$(.shipyard/bin/fetch.sh "https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/syft_${SYFT_VERSION}_linux_amd64.tar.gz" "$SYFT_SHA256")
tar -xzf "$archive" -C /usr/local/bin syft
trivy fs --config trivy.yaml .
trivy config --config trivy.yaml .
syft scan dir:. -c .syft.yaml
ls -l sbom.cdx.json sbom.spdx.json

#!/usr/bin/env bash
set -euo pipefail

area="$1"
image_var="$2"
script="$3"
here=$(cd "$(dirname "$0")" && pwd)

if [ "$area" != always ]; then
  decision=$("$here/changed.sh" "$area")
  if [ "$decision" != run ]; then
    echo "no $area changes in this pull request, skipped"
    exit 0
  fi
fi

set -a
. "$here/../versions"
set +a
image="${!image_var:?unknown image variable $image_var}"

docker version --format 'docker {{.Server.Version}}'
name="astra-ci-${SHIPYARD_JOB_ID:?}-$$"
trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT

env_args=(--env-file "$here/../versions" -e CI -e SHIPYARD_EVENT -e SHIPYARD_GIT_REF -e SHIPYARD_GIT_SHA)
for var in ${CONTAINER_ENV:-}; do
  env_args+=(-e "$var")
done
for volume in ${CONTAINER_VOLUMES:-}; do
  env_args+=(-v "$volume")
done

status=0
tar -C "${SHIPYARD_WORKSPACE:?}" -cf - . | timeout "${CONTAINER_TIMEOUT:-30m}" docker run -i --init --name "$name" \
  "${env_args[@]}" \
  -v astra-ci-downloads:/var/cache/astra-ci \
  -v astra-ci-cargo-registry:/usr/local/cargo/registry \
  -v astra-ci-target-core:/w/core/target \
  -v astra-ci-target-desktop:/w/apps/desktop/src-tauri/target \
  -v astra-ci-trivy:/root/.cache/trivy \
  -v astra-ci-android-sdk:/opt/android-sdk \
  -v astra-ci-cargo-tools:/opt/cargo-tools \
  -w /w --entrypoint sh "$image" -c 'tar --no-same-owner -xf - -C /w && exec bash -euo pipefail "$1"' sh "$script" || status=$?
for output in ${CONTAINER_OUTPUTS:-}; do
  docker cp "$name:/w/$output" "$SHIPYARD_WORKSPACE/$output" || [ "$status" != 0 ] || status=1
done
exit "$status"

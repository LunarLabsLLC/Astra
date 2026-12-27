set -eu
if [ -n "${EXPECTED_VERSION:-}" ] && [ "$EXPECTED_VERSION" != "$1" ]; then
  echo "the files were built as $EXPECTED_VERSION but this release is $1" >&2
  exit 1
fi
echo "version=$1" >> "${GITHUB_OUTPUT:-/dev/null}"

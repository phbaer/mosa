#!/bin/sh
# Fetches mosa-upload of the release this action belongs to, checks its
# SHA-256 and runs it. A mosa-upload on the PATH is used as it is.
set -eu

fail() {
  echo "::error::$1"
  exit 2
}

if command -v mosa-upload > /dev/null; then
  exec mosa-upload
fi

[ "$(uname -s)" = Linux ] || fail "mosa-upload has builds for Linux and Windows only."
case $(uname -m) in
  x86_64 | amd64) name=mosa-upload_linux_amd64 ;;
  aarch64 | arm64) name=mosa-upload_linux_arm64 ;;
  *) fail "mosa-upload has no build for $(uname -m)." ;;
esac
release=$(sed -n 's/^version = "\(.*\)"$/\1/p' "$GITHUB_ACTION_PATH/../../pyproject.toml" | head -n 1)
[ -n "$release" ] || fail "The release of this action is unknown."
from="${MOSA_UPLOAD_DOWNLOADS%/}/v$release"
folder=$(mktemp -d)
trap 'rm -rf "$folder"' EXIT

fetch() {
  if command -v curl > /dev/null; then
    curl -fsSL --retry 3 --max-time 300 -o "$folder/$1" "$from/$1"
  elif command -v wget > /dev/null; then
    wget -q -T 60 -O "$folder/$1" "$from/$1"
  else
    fail "The job needs curl or wget, or mosa-upload on the PATH."
  fi || fail "$from/$1 cannot be downloaded."
}

fetch "$name"
expected=$MOSA_UPLOAD_SHA256
if [ -z "$expected" ]; then
  fetch SHA256SUMS
  expected=$(sed -n "s/^\([0-9a-f]\{64\}\) [ *]$name\$/\1/p" "$folder/SHA256SUMS")
fi
actual=$(sha256sum "$folder/$name" | cut -d ' ' -f 1)
[ "$actual" = "$(printf '%s' "$expected" | tr 'A-F' 'a-f')" ] || fail "$name has the SHA-256 $actual, expected ${expected:-one in SHA256SUMS}."
chmod 700 "$folder/$name"
"$folder/$name"

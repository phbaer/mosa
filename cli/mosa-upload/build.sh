#!/bin/sh
# Builds mosa-upload for every supported system: build.sh VERSION DIRECTORY
# The same source, version and Go release give the same bytes.
set -eu
version=$1
mkdir -p "$2"
out=$(cd "$2" && pwd)
cd "$(dirname "$0")"
export CGO_ENABLED=0
for target in linux/amd64 linux/arm64 windows/amd64 windows/arm64; do
  export GOOS="${target%/*}" GOARCH="${target#*/}"
  suffix=
  if [ "$GOOS" = windows ]; then suffix=.exe; fi
  go build -trimpath -buildvcs=false -ldflags "-s -w -X main.version=$version" -o "$out/mosa-upload_${GOOS}_$GOARCH$suffix" .
done
cd "$out"
sha256sum mosa-upload_* > SHA256SUMS

#!/usr/bin/env bash
# Builds the release files into dist/ (or the folder given). The Go version is
# pinned in go.mod, so the same source gives the same bytes on any machine.
set -euo pipefail
out=$(mkdir -p "${1:-dist}" && cd "${1:-dist}" && pwd)
cd "$(dirname "$0")/.."
version=$(cat VERSION)
GOTOOLCHAIN=$(awk '$1 == "toolchain" { print $2 }' go.mod)
export GOTOOLCHAIN CGO_ENABLED=0 GOOS=linux GOFLAGS= GOAMD64=v1 GOARM64=v8.0
rm -f "$out"/certpulse-linux-* "$out"/SHA256SUMS.txt
for arch in amd64 arm64; do
	GOARCH=$arch go build -trimpath -buildvcs=false \
		-ldflags "-s -w -X main.version=$version" -o "$out/certpulse-linux-$arch" ./cmd/certpulse
	gzip -9nk "$out/certpulse-linux-$arch"
done
cd "$out"
# The unpacked files are listed too, to compare with an installed certpulse.
sha256sum certpulse-linux-* >SHA256SUMS.txt
rm certpulse-linux-amd64 certpulse-linux-arm64
cat SHA256SUMS.txt

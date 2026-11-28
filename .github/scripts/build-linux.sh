#!/bin/sh
set -eu
version=$1
mkdir -p dist
for arch in amd64 arm64; do
  CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath \
    -ldflags "-s -w -X main.buildVersion=$version" \
    -o "dist/tunix-linux-$arch" ./cmd/tunix
done
(cd dist && sha256sum tunix-linux-amd64 tunix-linux-arm64 > SHA256SUMS)
dist/tunix-linux-amd64 version | grep -Fx "$version"

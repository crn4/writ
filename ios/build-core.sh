#!/bin/sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out="$here/Core"
min="${IPHONEOS_DEPLOYMENT_TARGET:-27.0}"
PATH="$PATH:/usr/local/go/bin:/opt/homebrew/bin"
command -v go >/dev/null || { echo "error: go not found" >&2; exit 1; }
sdk=$(xcrun -sdk iphoneos --show-sdk-path)
cc=$(xcrun -sdk iphoneos -f clang)
flags="-isysroot $sdk -arch arm64 -miphoneos-version-min=$min"
mkdir -p "$out"
cd "$here/../agent/cmd/writ-ios"
GOOS=ios GOARCH=arm64 CGO_ENABLED=1 GOFLAGS=-p=4 CC="$cc" CGO_CFLAGS="$flags" CGO_LDFLAGS="$flags" \
	go build -buildmode=c-archive -trimpath -ldflags='-s -w' -o "$out/libwrit.a" .
mv "$out/libwrit.h" "$out/writ.h"

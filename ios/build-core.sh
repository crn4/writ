#!/bin/sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out="$here/Core"
min="${IPHONEOS_DEPLOYMENT_TARGET:-27.0}"
PATH="$PATH:/usr/local/go/bin:/opt/homebrew/bin"
command -v go >/dev/null || { echo "error: go not found" >&2; exit 1; }
platform="${PLATFORM_NAME:-iphoneos}"
sdk=$(xcrun -sdk "$platform" --show-sdk-path)
cc=$(xcrun -sdk "$platform" -f clang)
case $platform in
iphoneos) flags="-isysroot $sdk -arch arm64 -miphoneos-version-min=$min" ;;
iphonesimulator) flags="-isysroot $sdk -target arm64-apple-ios$min-simulator" ;;
*) echo "error: unknown platform $platform" >&2; exit 1 ;;
esac
mkdir -p "$out"
cd "$here/../agent/cmd/writ-ios"
GOOS=ios GOARCH=arm64 CGO_ENABLED=1 GOFLAGS=-p=4 CC="$cc" CGO_CFLAGS="$flags" CGO_LDFLAGS="$flags" \
	go build -buildmode=c-archive -trimpath -ldflags='-s -w' -o "$out/libwrit.a" .
mv "$out/libwrit.h" "$out/writ.h"

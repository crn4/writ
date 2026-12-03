#!/bin/sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
ndk_version=30.0.16248370
api=31
sdk="${ANDROID_HOME:-$HOME/Library/Android/sdk}"
ndk="$sdk/ndk/$ndk_version"
[ -f "$ndk/source.properties" ] || { echo "error: NDK $ndk_version not found in $sdk/ndk" >&2; exit 1; }
grep -q "Pkg.Revision = $ndk_version" "$ndk/source.properties" || { echo "error: $ndk is not NDK $ndk_version" >&2; exit 1; }
case $(uname -s) in
Darwin) host=darwin-x86_64 ;;
Linux) host=linux-x86_64 ;;
*) echo "error: unsupported host" >&2; exit 1 ;;
esac
cc="$ndk/toolchains/llvm/prebuilt/$host/bin/aarch64-linux-android$api-clang"
PATH="$PATH:/usr/local/go/bin:/opt/homebrew/bin"
command -v go >/dev/null || { echo "error: go not found" >&2; exit 1; }
out="$here/app/src/main/jniLibs/arm64-v8a"
mkdir -p "$out"
cd "$here/../agent/cmd/writ-android"
GOOS=android GOARCH=arm64 CGO_ENABLED=1 GOFLAGS=-p=4 CC="$cc" \
	go build -buildmode=c-shared -trimpath -ldflags='-s -w -extldflags=-Wl,-z,max-page-size=16384' -o "$out/libwrit.so" .
rm -f "$out/libwrit.h"

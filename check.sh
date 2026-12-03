#!/bin/sh
set -eu
cd "$(dirname "$0")"
mode=${1:-fast}
case $mode in
fast | full) ;;
*) echo "usage: ./check.sh [fast|full]" >&2; exit 2 ;;
esac
export GOFLAGS=-p=4 GOMAXPROCS=2
modules=". agent anchor"
tagsets="none live live,stand,nat stand,macstand snapstand retainshort testrules2"
ran=0
skipped=

echo "== gofmt"
files=$(git ls-files -co --exclude-standard '*.go')
[ -n "$files" ] || { echo "no Go files found"; exit 1; }
bad=$(gofmt -l $files)
[ -z "$bad" ] || { echo "$bad"; exit 1; }
ran=$((ran + 1))

echo "== go vet"
for m in $modules; do
	for os in darwin linux; do
		for tags in $tagsets; do
			[ "$tags" = none ] && tags=
			(cd "$m" && GOOS=$os go vet -tags "$tags" ./...) || { echo "vet failed: $m $os [$tags]"; exit 1; }
			ran=$((ran + 1))
		done
	done
done
for m in . anchor; do
	(cd "$m" && GOOS=windows go vet ./...) || { echo "vet failed: $m windows"; exit 1; }
	ran=$((ran + 1))
done
ndk_version=$(sed -n 's/^ndk_version=//p' android/build-core.sh)
sdk="${ANDROID_HOME:-$HOME/Library/Android/sdk}"
host=darwin-x86_64
[ "$(uname -s)" = Linux ] && host=linux-x86_64
cc="$sdk/ndk/$ndk_version/toolchains/llvm/prebuilt/$host/bin/aarch64-linux-android31-clang"
if [ -x "$cc" ]; then
	(cd agent && GOOS=android GOARCH=arm64 CGO_ENABLED=1 CC="$cc" go vet ./cmd/writ-android ./mobile/... ./join) || { echo "vet failed: android"; exit 1; }
	ran=$((ran + 1))
else
	skipped="$skipped Android-vet(no-NDK-$ndk_version)"
fi

echo "== mutant patterns"
python3 model/gomutants.py --check
ran=$((ran + 1))

echo "== go test ($mode)"
short=-short
[ "$mode" = full ] && short=
for m in $modules; do
	(cd "$m" && go test $short -p 4 -count=1 -timeout 1800s ./...) || { echo "tests failed: $m"; exit 1; }
	ran=$((ran + 1))
done
echo "== ok ($mode): $ran checks passed${skipped:+; skipped:$skipped}"

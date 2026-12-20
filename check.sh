#!/bin/sh
set -eu
cd "$(dirname "$0")"
mode=${1:-fast}
case $mode in
fast | full) ;;
stands) exec ./check-stands.sh ;;
*) echo "usage: ./check.sh [fast|full|stands]" >&2; exit 2 ;;
esac
export GOFLAGS=-p=4 GOMAXPROCS=2
tagsets="none live live,stand,nat stand,macstand snapstand,scale retainshort testrulesnext standunchecked"
ran=0
skipped=

echo "== gofmt"
files=$(git ls-files -co --exclude-standard '*.go')
[ -n "$files" ] || { echo "no Go files found"; exit 1; }
bad=$(gofmt -l $files)
[ -z "$bad" ] || { echo "$bad"; exit 1; }
ran=$((ran + 1))

echo "== go vet"
for os in darwin linux; do
	for tags in $tagsets; do
		[ "$tags" = none ] && tags=
		GOOS=$os go vet -tags "$tags" ./... || { echo "vet failed: $os [$tags]"; exit 1; }
		ran=$((ran + 1))
	done
done
pkgs=$(GOOS=windows go list ./...)
pkgs=$(printf '%s\n' "$pkgs" | grep -v '^github.com/crn4/writ/agent/' | grep -v '^github.com/crn4/writ/cmd/writ-\(ios\|android\)$')
GOOS=windows go vet $pkgs || { echo "vet failed: windows"; exit 1; }
ran=$((ran + 1))
ndk_version=$(sed -n 's/^ndk_version=//p' android/build-core.sh)
sdk="${ANDROID_HOME:-$HOME/Library/Android/sdk}"
host=darwin-x86_64
[ "$(uname -s)" = Linux ] && host=linux-x86_64
cc="$sdk/ndk/$ndk_version/toolchains/llvm/prebuilt/$host/bin/aarch64-linux-android31-clang"
if [ -x "$cc" ]; then
	GOOS=android GOARCH=arm64 CGO_ENABLED=1 CC="$cc" go vet ./cmd/writ-android ./agent/mobile/... ./agent/join || { echo "vet failed: android"; exit 1; }
	ran=$((ran + 1))
else
	skipped="$skipped Android-vet(no-NDK-$ndk_version)"
fi

echo "== mutant patterns"
python3 model/gomutants.py --check
ran=$((ran + 1))

echo "== model traces"
python3 model/budgettraces.py --check
ran=$((ran + 1))

echo "== go test ($mode)"
short=-short
[ "$mode" = full ] && short=
go test $short -p 4 -count=1 -timeout 1800s ./... || { echo "tests failed"; exit 1; }
ran=$((ran + 1))
if [ "$mode" = full ]; then
	echo "== Linux tests and stands in Docker"
	code=0
	env -u WRIT_STANDS_PARTS -u WRIT_STANDS_RUN -u WRIT_STANDS_LIMIT -u WRIT_STANDS_IMAGE ./check-stands.sh || code=$?
	case $code in
	0) ran=$((ran + 1)) ;;
	3) skipped="$skipped stands(no-Docker)" ;;
	*) echo "stands failed"; exit 1 ;;
	esac
fi
echo "== ok ($mode): $ran checks passed${skipped:+; skipped:$skipped}"

#!/bin/sh
set -eu
cd "$(dirname "$0")"
swift build -c release -j 4
app=build/WritBar.app
rm -rf "$app"
mkdir -p "$app/Contents/MacOS"
cp "$(swift build -c release --show-bin-path)/WritBar" "$app/Contents/MacOS/WritBar"
cp Info.plist "$app/Contents/Info.plist"
codesign --force --sign - "$app"
echo "$app"

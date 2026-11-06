#!/bin/sh
set -eu
cd "$(dirname "$0")"
swift build -c release -j 4
app=build/WritBar.app
rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
bin=$(swift build -c release --show-bin-path)
cp "$bin/WritBar" "$app/Contents/MacOS/WritBar"
cp -R "$bin/WritBar_WritBar.bundle" "$app/Contents/Resources/"
cp WritBar.icns "$app/Contents/Resources/WritBar.icns"
cp Info.plist "$app/Contents/Info.plist"
codesign --force --sign - "$app"
echo "$app"

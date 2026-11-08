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
rev=$(git rev-parse --short=12 HEAD 2>/dev/null || echo unknown)
if [ -n "$(git status --porcelain -- . 2>/dev/null)" ]; then rev="$rev+dirty"; fi
/usr/libexec/PlistBuddy -c "Add :WritRevision string $rev" "$app/Contents/Info.plist"
codesign --force --sign - "$app"
echo "$app"

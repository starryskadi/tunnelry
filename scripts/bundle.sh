#!/bin/sh
# Builds dist/Tunnelry.app: the app and the root helper (with the WireGuard engine inside) in one bundle.
#   scripts/bundle.sh            release build
#   scripts/bundle.sh debug      debug build
#   VERSION=1.2.3 scripts/bundle.sh   sets the version (default 0.1.0)
set -eu
cd "$(dirname "$0")/.."
profile=${1:-release}
version=${VERSION:-0.1.0}
# always for Apple Silicon, also when an Intel Mac builds it
target=aarch64-apple-darwin out=target
[ "$(uname -m)" = arm64 ] || { rustup target add $target; export CARGO_BUILD_TARGET=$target; out=target/$target; }
if [ "$profile" = release ]; then cargo build --release -p app -p tunnel-helper; else cargo build -p app -p tunnel-helper; fi
app="dist/Tunnelry.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
# drawn by scripts/icon.swift
cp assets/AppIcon.icns "$app/Contents/Resources/AppIcon.icns"
cp LICENSE "$app/Contents/Resources/LICENSE.txt"
# made by scripts/licenses.py for releases
[ ! -f THIRD-PARTY-LICENSES.txt ] || cp THIRD-PARTY-LICENSES.txt "$app/Contents/Resources/"
for b in tunnel-app tunnel-helper; do
  # a new file each time: macOS remembers the signature of one that is overwritten
  cp "$out/$profile/$b" "$app/Contents/MacOS/$b.new"
  mv -f "$app/Contents/MacOS/$b.new" "$app/Contents/MacOS/$b"
done
cat > "$app/Contents/Info.plist" <<P
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.starry.tunnelapp</string>
<key>CFBundleName</key><string>Tunnelry</string>
<key>CFBundleExecutable</key><string>tunnel-app</string>
<key>CFBundleIconFile</key><string>AppIcon</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>$version</string>
<key>CFBundleVersion</key><string>$version</string>
<key>LSMinimumSystemVersion</key><string>13.0</string>
<key>NSHighResolutionCapable</key><true/>
</dict></plist>
P
# ad-hoc signature (no Apple account): fine on this Mac, other Macs will warn
codesign --force --sign - "$app/Contents/MacOS/tunnel-helper"
codesign --force --sign - "$app"
echo "$app"

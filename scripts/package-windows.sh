#!/bin/sh
# Builds dist/Tunnelry-<version>-windows-x64.zip. Runs in Git Bash.     VERSION=1.2.3 scripts/package-windows.sh
set -eu
cd "$(dirname "$0")/.."
version=${VERSION:-0.1.0}
cargo build --release --locked -p app -p tunnel-helper
rm -rf dist/windows && mkdir -p dist/windows/Tunnelry
cp target/release/tunnel-app.exe dist/windows/Tunnelry/Tunnelry.exe
cp target/release/tunnel-helper.exe dist/windows/Tunnelry/
cp LICENSE dist/windows/Tunnelry/LICENSE.txt
[ ! -f THIRD-PARTY-LICENSES.txt ] || cp THIRD-PARTY-LICENSES.txt dist/windows/Tunnelry/
scripts/wireguard-dll.sh dist/windows/Tunnelry
(cd dist/windows && 7z a -bso0 "../Tunnelry-$version-windows-x64.zip" Tunnelry)
ls -l dist/*.zip

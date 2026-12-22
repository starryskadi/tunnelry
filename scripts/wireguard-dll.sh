#!/bin/sh
# Puts WireGuard's signed Windows driver into a folder:   scripts/wireguard-dll.sh target/release [amd64|arm64]
# Not kept in the repository; the checksum makes sure that it is always the same file.
set -eu
version=1.1
sum=dceb30a9bc4be48cce0f74160fc88a585a2c2627366e8f846fc6658f9038dace
to=$1 arch=${2:-amd64}
tmp=$(mktemp -d)
curl -fsSL --retry 3 -o "$tmp/w.zip" "https://download.wireguard.com/wireguard-nt/wireguard-nt-$version.zip"
echo "$sum  $tmp/w.zip" | { sha256sum -c - 2>/dev/null || shasum -a 256 -c -; }
mkdir -p "$to"
# Git Bash on Windows has no unzip
if command -v unzip >/dev/null; then unzip -qo "$tmp/w.zip" -d "$tmp"; else (cd "$tmp" && 7z x -y -bso0 w.zip); fi
cp "$tmp/wireguard-nt/bin/$arch/wireguard.dll" "$to/wireguard.dll"
cp "$tmp/wireguard-nt/LICENSE.txt" "$to/wireguard-LICENSE.txt"

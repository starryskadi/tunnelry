#!/bin/sh
# Builds dist/tunnelry_<version>_<arch>.deb and the same files as .tar.gz (for other distributions).
#   VERSION=1.2.3 scripts/package-linux.sh
set -eu
cd "$(dirname "$0")/.."
version=${VERSION:-0.1.0}
arch=$(dpkg --print-architecture)
target=${CARGO_TARGET_DIR:-target}/release
cargo build --release --locked -p app -p tunnel-helper
rm -rf dist/deb && root=dist/deb/tunnelry_${version}_$arch
lib=$root/usr/lib/tunnelry share=$root/usr/share
mkdir -p "$lib" "$root/usr/bin" "$share/applications" "$share/icons/hicolor/256x256/apps" "$share/doc/tunnelry" "$root/DEBIAN"
install -m 755 "$target/tunnel-app" "$target/tunnel-helper" "$lib/"
strip "$lib/tunnel-app" "$lib/tunnel-helper"
ln -s ../lib/tunnelry/tunnel-app "$root/usr/bin/tunnelry"
install -m 644 assets/tunnelry.png "$share/icons/hicolor/256x256/apps/tunnelry.png"
install -m 644 LICENSE "$share/doc/tunnelry/copyright"
[ ! -f THIRD-PARTY-LICENSES.txt ] || install -m 644 THIRD-PARTY-LICENSES.txt "$share/doc/tunnelry/"
cat > "$share/applications/tunnelry.desktop" <<'D'
[Desktop Entry]
Type=Application
Name=Tunnelry
Comment=Several WireGuard VPNs at once
Exec=tunnelry
Icon=tunnelry
Categories=Network;
Keywords=VPN;WireGuard;Proxy;
D
cat > "$root/DEBIAN/control" <<D
Package: tunnelry
Version: $version
Architecture: $arch
Maintainer: Tunnelry <25404467+starryskadi@users.noreply.github.com>
Homepage: https://github.com/starryskadi/tunnelry
Section: net
Priority: optional
Depends: libc6 (>= 2.35), libgcc-s1, libfreetype6, libxcb1, libxcb-xkb1, libxkbcommon0, libxkbcommon-x11-0, libwayland-client0, libvulkan1, mesa-vulkan-drivers, iproute2, curl, polkitd | policykit-1, systemd
Description: Several WireGuard VPNs at once
 Keep several VPNs connected at the same time, and choose for each what uses
 it: all traffic, or only the addresses and apps on its list.
D
# the helper was installed by the app, not by the package
cat > "$root/DEBIAN/prerm" <<'D'
#!/bin/sh
set -e
if [ "$1" = remove ] && [ -f /etc/systemd/system/tunnelry-helper.service ]; then
  # otherwise the VPNs stay on, with nothing left to disconnect them
  /usr/local/libexec/tunnelry-helper --down-all || true
  systemctl disable --now tunnelry-helper.service || true
  rm -f /etc/systemd/system/tunnelry-helper.service /usr/local/libexec/tunnelry-helper /var/run/tunnel-app.sock
  systemctl daemon-reload || true
fi
D
chmod 755 "$root/DEBIAN/prerm"
dpkg-deb --root-owner-group --build "$root" dist >/dev/null
tar -C "$root" --owner=0 --group=0 --exclude=./DEBIAN -czf "dist/tunnelry_${version}_$arch.tar.gz" .
ls -l dist/*.deb dist/*.tar.gz

#!/bin/bash
# For CI: installs the package, opens Tunnelry on a virtual screen, and keeps a picture in dist/window-linux.png
set -eu
cd "$(dirname "$0")/.."
sudo apt-get install -y -qq ./dist/*.deb xvfb openbox imagemagick dbus-x11 fonts-noto-core >/dev/null
export DISPLAY=:9 TUNNEL_APP_DIR=$(mktemp -d)
Xvfb :9 -screen 0 1100x820x24 >/dev/null 2>&1 & sleep 2; openbox >/dev/null 2>&1 & eval "$(dbus-launch --sh-syntax)"
tunnelry & app=$!; sleep 8
kill -0 $app
import -window root dist/window-linux.png
light=$(convert dist/window-linux.png -crop 1x1+700+600 -format '%[fx:100*intensity]' info:); echo "brightness inside the window: $light"
kill $app
[ "${light%.*}" -gt 80 ] # a window that shows nothing is black
sudo apt-get remove -y -qq tunnelry >/dev/null

#!/bin/sh
# What building Tunnelry on Debian or Ubuntu needs.
set -eu
sudo apt-get update -qq
sudo apt-get install -y -qq --no-install-recommends build-essential pkg-config libxcb1-dev libxkbcommon-dev libxkbcommon-x11-dev \
  libwayland-dev libfreetype-dev libfontconfig-dev libvulkan1 wireguard-tools >/dev/null

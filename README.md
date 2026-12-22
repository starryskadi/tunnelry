<p align="center"><img src="docs/images/banner.png" alt="Tunnelry: several WireGuard VPNs at once. You choose what uses each one."></p>

<p align="center">
  <a href="https://github.com/starryskadi/tunnelry/releases/latest">Download</a> ·
  <a href="docs/guide.md">How-to guide</a> ·
  <a href="SECURITY.md">Security</a>
</p>

Tunnelry is a VPN app for macOS, Windows and Linux that speaks WireGuard. Keep your office VPN and another one connected at the same time,
and decide for each: all traffic, or only the addresses and apps you choose.

- **Several VPNs at once.** Each has its own switch, settings and rules.
- **Only what you choose.** Send `192.168.1.40`, a whole network, or just one browser through a VPN. The rest stays direct.
- **A proxy for every VPN.** Point any browser or command line tool at a local SOCKS5 or HTTP address. If the VPN is off,
  the proxy stops; it never goes around the VPN.
- **Your existing files work.** Import `.conf` files, or the `.zip` that the WireGuard app exports.
- **Nothing else to install.** WireGuard is built in. No command line tools, no account.
- **Always at hand.** The icon in the menu bar or system tray shows whether you are connected. Opens at login and reconnects what was on.

![The page of a VPN, with the addresses and apps that use it](docs/images/overview.png)

## Install

Download the file for your system from the [latest release](https://github.com/starryskadi/tunnelry/releases/latest).

### Mac

You need Apple Silicon and macOS 13 or later.

1. Open `Tunnelry-…-apple-silicon.zip` and move
   **Tunnelry** to your Applications folder.
2. Open it. The app is not notarized by Apple, so macOS blocks it the first time. Go to **System Settings → Privacy &
   Security**, scroll down, and click **Open Anyway**.
3. Click **Install helper** and enter your Mac password. macOS lets only an administrator create VPN connections; this small
   background helper does it for the app.

### Windows

You need 64-bit Windows 10 (version 2004) or later, on an Intel or AMD processor.

1. Right-click `Tunnelry-…-windows-x64.zip`, choose **Extract All**, and move the **Tunnelry** folder to where it can stay,
   for example your user folder.
2. Open **Tunnelry.exe** in it. The app is not signed, so Windows warns you the first time: click **More info**, then
   **Run anyway**.
3. Click **Install helper** and allow it.

### Linux

You need a 64-bit distribution with systemd, such as Ubuntu 24.04 or Debian 13, or later, and a graphics driver with Vulkan.
It also starts on Ubuntu 22.04 and Debian 12, but without a graphics card (in a virtual machine) the window stays black there.

1. Install the package, `amd64` for Intel and AMD or `arm64` for ARM: `sudo apt install ./tunnelry_*_amd64.deb`. On other
   distributions, unpack the `.tar.gz` into `/`.
2. Open **Tunnelry** from the menu of your desktop.
3. Click **Install helper** and enter your password.

GNOME shows tray icons only with the [AppIndicator extension](https://extensions.gnome.org/extension/615/appindicator-support/),
which Ubuntu has already.

### Check a download

To check that a download was built by this repository from this source, with the [GitHub CLI](https://cli.github.com):

```sh
gh attestation verify <file> --repo starryskadi/tunnelry
```

Next: [connect your first VPN](docs/guide.md#connect-your-first-vpn).

## Good to know

- Tunnelry is young. Restoring DNS settings and changing Wi-Fi while connected have had little testing. The Windows and Linux
  versions are new and were tested by programs on fresh machines, not yet by people in daily use.
- On Linux, browsers and apps installed as Snap or Flatpak are not in the list of apps. Set their proxy by hand.
- On Windows, updating or restarting the helper disconnects your VPNs for a moment.
- There is no kill switch: on a network you do not trust, some traffic may go around the VPN. See [Security](SECURITY.md).
- With **All traffic**, a VPN without an IPv6 address leaves IPv6 connections direct. The app tells you when that is so.
- Apps are sent through a VPN by a proxy setting. Browsers follow it well; some parts of other apps may not.
- The proxy carries TCP only, and it runs while Tunnelry is open.

## Build it yourself

You need [Rust](https://rustup.rs), and Xcode on a Mac, the Visual Studio C++ build tools on Windows, or
`scripts/linux-packages.sh` on Debian and Ubuntu. The right Rust version is installed by itself.

```sh
git clone https://github.com/starryskadi/tunnelry && cd tunnelry
cargo test --workspace
scripts/bundle.sh             # Mac: dist/Tunnelry.app
scripts/package-windows.sh    # Windows, in Git Bash: a .zip in dist
scripts/package-linux.sh      # Linux: a .deb and a .tar.gz in dist
```

Before you commit, switch on the check for secrets. It stops a commit that contains a VPN key or a password:

```sh
brew install gitleaks         # or from https://github.com/gitleaks/gitleaks
git config core.hooksPath .githooks
```

| Folder | What it is |
| --- | --- |
| `app` | The window, the menu bar icon and the proxies ([gpui](https://www.gpui.rs)) |
| `helper` | The background helper that runs as root, with the WireGuard engine ([boringtun](https://github.com/cloudflare/boringtun); on Windows [WireGuardNT](https://git.zx2c4.com/wireguard-nt/about/)) |
| `core` | Reading, checking and saving configs, shared by both |

To make a release, push a tag such as `v0.2.0`. GitHub tests, builds and publishes it.

## License

[MIT](LICENSE). The Windows download also contains `wireguard.dll`, which has [its own license](https://git.zx2c4.com/wireguard-nt/tree/prebuilt-binaries-license.txt).
WireGuard is a registered trademark of Jason A. Donenfeld. Tunnelry is an independent project and is not
connected with or endorsed by the WireGuard project.

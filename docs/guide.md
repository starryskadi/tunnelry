# How to use Tunnelry

- [Connect your first VPN](#connect-your-first-vpn)
- [Send only some addresses through a VPN](#send-only-some-addresses-through-a-vpn)
- [Send one browser or app through a VPN](#send-one-browser-or-app-through-a-vpn)
- [Use your own browser, or the command line](#use-your-own-browser-or-the-command-line)
- [Send everything through a VPN](#send-everything-through-a-vpn)
- [Read the icon](#read-the-icon)
- [Opening at login](#opening-at-login)
- [When something does not work](#when-something-does-not-work)
- [Remove Tunnelry](#remove-tunnelry)

## Connect your first VPN

You need a WireGuard file from your VPN provider or from whoever runs your office VPN. Moving from the WireGuard app? There,
choose **File → Export Tunnels to Zip**.

1. In Tunnelry, click **Add VPN**.
2. Click **Import a file** and choose the `.conf` or `.zip` file. To type the details yourself, click **Enter by hand**.
3. Turn on the switch next to the VPN's name.

![The page for adding a VPN](images/add.png)

The first time, Tunnelry asks to install its helper. Click the button and enter your password, or allow it on Windows.

Use a VPN in one app at a time. If the same VPN is also on in the WireGuard app, or on another device, the server sees one
device in two places and the connection drops in and out.

A file from the WireGuard app's export holds your private key. Delete it once the import has worked.

## Send only some addresses through a VPN

For example, to reach a server at `192.168.1.40` in your office while everything else stays on your own connection:

1. Click the VPN, then choose **Only what I choose**.
2. Click **+ Address** and type `192.168.1.40`. For a whole network, type something like `10.0.0.0/8`. You can enter several,
   with spaces between them.
3. Click **Add**.

It applies at once; a connected VPN reconnects for a moment. Use the **×** next to an address to take it off the list.

## Send one browser or app through a VPN

1. Click the VPN and choose **Only what I choose**.
2. Click **+ App** and pick one from the list.
3. Click **Open** next to it. Always open the app from here when you want it to use the VPN.

Browsers such as Chrome open a separate window with its own logins, so your normal window stays direct. Quit other apps
before you open them from Tunnelry.

## Use your own browser, or the command line

Every VPN can have its own local address that never changes.

1. On the VPN's page, under **Set up a browser yourself**, click **Get address**. You get something like `127.0.0.1:17294`.
2. Enter it in your browser as a **SOCKS5** proxy (and turn on "Proxy DNS" in Firefox), or as an HTTP proxy.

For the command line, click the copy button next to **Terminal** and paste into your terminal window. Tools that follow the
usual proxy settings, such as `curl` and `git`, then use the VPN in that window.

To check it, this should show the VPN's address and not your own:

```sh
curl -x socks5h://127.0.0.1:17294 https://1.1.1.1/cdn-cgi/trace
```

The proxy works while Tunnelry is open and the VPN is on. Otherwise connections fail, so nothing goes out directly by
mistake.

## Send everything through a VPN

Click the VPN and choose **All traffic**. Only one VPN can do this at a time; others can stay on with **Only what I choose**.
While it is on, your computer uses the DNS servers from the VPN's settings, and gets its own back when you disconnect.

If you see a note about IPv6, the VPN has no IPv6 address and IPv6 connections still go out directly.

To see the address websites get, click **Show** next to **Address websites see**. This asks Cloudflare (`1.1.1.1`).

## Read the icon

It is in the menu bar on a Mac, and in the system tray on Windows and Linux.

| Icon | Meaning |
| --- | --- |
| Empty arch | Not connected |
| Arches moving towards you | Connecting |
| Solid arch | Connected |
| Arch with an exclamation mark | The server does not answer |

Click it to switch VPNs on and off without opening the window.

## Opening at login

Tunnelry opens when you log in (on Linux and Windows too) and reconnects the VPNs that were on. If the network is not there yet, it keeps trying for
five minutes. To stop this, click the icon and untick **Open at Login**.

## When something does not work

**"No answer from the server."** Check your internet connection first. Then check that the VPN is not on in another app or on
another device, and that **Server address** and **Server key** under **Settings** are right. Some networks block WireGuard;
try another one, such as your phone's.

**An address on the list does not open.** The VPN server must allow it too. Ask whoever runs it.

**An app does not use the VPN.** Quit it completely, then open it from Tunnelry. Some apps ignore proxy settings; add the
addresses they use instead.

**"The helper" is missing or out of date.** Click the button at the top of the window, or use **Reinstall Background
Helper…**: on a Mac in the menu **Tunnelry**, elsewhere in the menu of the icon.

**No internet after a crash.** Open Tunnelry and connect and disconnect the VPN once. If it stays on a Mac, look in
**System Settings → Network → your network → Details → DNS** and remove servers you do not know. On Windows and Linux,
restart the computer.

The helper writes down what it does, without keys or passwords:

| System | Where |
| --- | --- |
| Mac | `/var/log/tunnelapp-helper.log` |
| Windows | `C:\Program Files\Tunnelry Helper\state\helper.log` (as administrator) |
| Linux | `journalctl -u tunnelry-helper` |

## Remove Tunnelry

On a Mac:

1. Disconnect all VPNs.
2. Click the menu bar icon and untick **Open at Login**.
3. In the menu at the top of the screen, choose **Tunnelry → Remove Background Helper…** and enter your password.
4. Quit Tunnelry and move it to the Trash.
5. To delete your VPNs too, delete the folder `~/Library/Application Support/TunnelApp`. It holds their private keys.
6. Delete `~/Library/LaunchAgents/com.starry.tunnelapp.login.plist` if it is there.

On Windows:

1. Disconnect all VPNs. Click the tray icon, untick **Open at Login**, then choose **Remove Background Helper…** and allow it.
2. Quit Tunnelry and delete its folder.
3. To delete your VPNs too, delete the folder `%LOCALAPPDATA%\Tunnelry`. It holds their private keys.

On Linux:

1. Disconnect all VPNs and quit Tunnelry.
2. `sudo apt remove tunnelry` also removes the helper. Without the package, choose **Remove Background Helper…** in the menu of
   the tray icon first, then delete the files.
3. To delete your VPNs too, delete the folder `~/.config/tunnelry`. It holds their private keys.
4. Delete `~/.config/autostart/tunnelry.desktop` if it is there.

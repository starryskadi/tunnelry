# Security

## Report a problem

Please do not open a public issue for a security problem. Use **Report a vulnerability** on the
[Security tab](https://github.com/starryskadi/tunnelry/security). Never include a private key or a whole config file.

## How it is built

- **The window** runs as you. It keeps your configs in `~/Library/Application Support/TunnelApp`, readable by your account only.
- **The helper** runs as root, because macOS lets only root create network interfaces, routes and DNS settings. It accepts
  requests only from the user who installed it, checks every value again, and never starts a shell.
- **The proxies** listen on `127.0.0.1` only. Their connections are tied to the VPN's interface: when the VPN is off, they
  fail and do not go out directly. Web pages cannot use them by calling the port.
- **Releases** are built by GitHub from the tagged source, with a signed record of that:
  `gh attestation verify <file> --repo starryskadi/tunnelry`.

## Known limits

- **Hostile networks.** "All traffic" works with routes; there is no kill switch. A network you do not trust can announce
  routes of its own, or lie about the address of your VPN server, and so keep some traffic outside the VPN. If the VPN engine
  crashes, traffic goes out directly. An IP address as the server address avoids the second problem.
- **IPv6.** A VPN without an IPv6 address leaves IPv6 connections direct with "All traffic". The app says so.
- **Other programs of yours.** Any program that runs as you can ask the helper to connect a VPN, use the proxies, and read
  your configs, just as you can.
- **Shared Macs.** Other users of the same Mac can use a running proxy. While Tunnelry is closed, another user could take its
  port, so point a browser at it only on a Mac you do not share.
- **No Apple signature.** The app is not notarized, so macOS cannot tell you who made it. Check the download as shown above.
  A malicious program already running as you could swap the helper before you type your password to install it.
- **Private keys** are in files, not in the Keychain.
- **Very wide networks in a config.** "Only what I choose" follows the networks in the file. A file with, say, four `/2`
  networks covers all of IPv4 without being called "All traffic". The networks are shown on the VPN's page: look at them
  before you connect a file you do not trust.
- **Two VPNs with the same network.** If macOS does not report the clash, the second one can show as connected while the
  traffic still goes through the first. This has not been tested.

## Review of 22 December 2026

Before the first release, all of the source was read by three independent AI reviewers, each with its own part, and every
finding was checked again in the code. This was a review of source code, not a penetration test by people. It found nothing
critical or high, and no way for another user or a config file to become root. What was not fixed is under "Known limits". Fixed:

| Severity | Problem |
| --- | --- |
| Medium | A plain `http://` site could be sent the client's next request, meant for another site, over the same proxy connection |
| Medium | A proxy could keep pointing at an interface that had just been given to another VPN |
| Medium | About 40 open connections could use up the app's files and block "Disconnect" |
| Medium | A config with a very wide IPv6 address could route traffic that no list showed |
| Medium | The VPN's DNS servers could stay on the Mac when putting back the old ones failed |
| Medium | A failed rename could lose a VPN's mode and list; a VPN named `..` could delete all others |
| Low | Other users could fill the helper's log; a foreign socket folder was trusted; a damaged settings file was silently replaced; the proxy could reach services of the Mac itself; opening at login remembered a temporary place |

`cargo audit` reports RUSTSEC-2026-0620 in `curve25519-dalek` 4.1.3, used by the WireGuard engine. It concerns AVX-512 code
for Intel and AMD processors, which the builds for Apple Silicon do not contain.

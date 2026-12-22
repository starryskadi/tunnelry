#!/bin/bash
# The whole helper on a real Linux with systemd: a WireGuard server in a network namespace, and the helper installed as a
# service. Changes the network of the computer for some seconds, so it only runs on GitHub's throwaway machines:
#   sudo CI=true scripts/test-linux.sh target/release
set -u
[ "${CI:-}" = true ] && [ "$(id -u)" = 0 ] || { echo "only for CI, as root"; exit 2; }
bin=$(cd "$1" && pwd); failed=0
is() { if [ "$2" = "$3" ]; then echo "ok    $1"; else echo "WRONG $1: '$2', not '$3'"; failed=1; fi; }
real=$(ip route show default | head -1)
clean() { ip link del c0; systemctl stop tunnelry-test; pkill -f 'tunnel-helper --engine'; ip netns del srv; } 2>/dev/null
trap clean EXIT

# the server: 192.0.2.1 outside the tunnel; 198.51.100.7, 10.9.0.1 (web) and 10.9.0.53 (DNS) are behind it
srv="ip netns exec srv"
ip netns add srv; ip link add c0 type veth peer name s0 netns srv; ip addr add 192.0.2.9/24 dev c0; ip link set c0 up
$srv ip link set lo up; $srv ip addr add 192.0.2.1/24 dev s0; $srv ip addr add 192.0.2.254/24 dev s0; $srv ip link set s0 up
for a in 198.51.100.7 10.9.0.1 10.9.0.53 10.8.0.99; do $srv ip addr add $a/32 dev lo; done
export CK=$(wg genkey); SK=$(wg genkey); CP=$(echo "$CK" | wg pubkey); export SP=$(echo "$SK" | wg pubkey)
$srv ip link add w0 type wireguard; $srv wg set w0 listen-port 51820 private-key <(echo "$SK") peer "$CP" allowed-ips 10.8.0.2/32
$srv ip link set w0 up; $srv ip route add 10.8.0.2/32 dev w0
cat > /tmp/srv.py <<'P'
import http.server, socketserver, socket, threading
class R(http.server.BaseHTTPRequestHandler):
    def do_GET(s): b = s.client_address[0].encode(); s.send_response(200); s.send_header('Content-Length', str(len(b))); s.end_headers(); s.wfile.write(b)
    def log_message(s, *a): pass
class T(socketserver.ThreadingMixIn, http.server.HTTPServer): pass
def dns():
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(('10.9.0.53', 53))
    while True:
        q, a = u.recvfrom(600); end = q.index(0, 12) + 5; one = q[end-4:end] == b'\0\1\0\1'
        u.sendto(q[:2] + b'\x81\x80' + q[4:6] + bytes([0, one, 0, 0, 0, 0]) + q[12:end] + (b'\xc0\x0c\0\1\0\1\0\0\0\1\0\4\x0a\x09\0\1' if one else b''), a)
threading.Thread(target=dns, daemon=True).start()
T(('0.0.0.0', 80), R).serve_forever()
P
$srv python3 /tmp/srv.py & 
cat > /tmp/ask.py <<'P'
import socket, json, sys, os
def ask(d):
    s = socket.socket(socket.AF_UNIX); s.settimeout(20); s.connect('/var/run/tunnel-app.sock'); s.sendall(json.dumps(d).encode() + b'\n'); return json.loads(s.makefile().readline())
a = sys.argv[1]
if a == 'up': r = ask({'cmd': 'up', 'name': 'V', 'mode': sys.argv[2], 'config': {'private_key': os.environ['CK'], 'addresses': ['10.8.0.2/24'], 'dns': ['10.9.0.53'], 'listen_port': None, 'mtu': None, 'peers': [{'public_key': os.environ['SP'], 'preshared_key': None, 'endpoint': '192.0.2.1:51820', 'allowed_ips': [sys.argv[3]], 'keepalive': None}]}})
elif a == 'down': r = ask({'cmd': 'down', 'name': 'V'})
else: r = ask({'cmd': 'status'})
print('error: ' + r['error'] if r['error'] else ' '.join(t['interface'] for t in r['tunnels']) or 'none')
P
useradd -m t1; useradd -m t2; me=$(id -u t1)
ask() { sudo -u t1 --preserve-env=CK,SP python3 /tmp/ask.py "$@"; }
get() { sudo -u t1 curl -s -m 4 "${@:2}" "http://$1/" || echo none; }

# as the app installs it, but under another name
mkdir -p /usr/local/libexec; install -m 755 "$bin/tunnel-helper" /usr/local/libexec/tunnelry-test
systemd-run -q --unit tunnelry-test -p KillMode=process -p Restart=always -p RestartSec=1 /usr/local/libexec/tunnelry-test --uid "$me"; sleep 1
is "status" "$(ask status)" none
is "another user is kept out" "$(sudo -u t2 python3 /tmp/ask.py status 2>/dev/null)" ""
i=$(ask up split 10.9.0.1/32)
is "listed address" "$(get 10.9.0.1)" 10.8.0.2; is "neighbour of the VPN address stays direct" "$(ip route get 10.8.0.99 | grep -c tunnelry)" 0
is "split leaves DNS alone" "$(resolvectl dns "$i" 2>/dev/null | grep -c 10.9.0.53)" 0
is "off" "$(ask down)" none; is "no rule left" "$(ip rule | grep -c tunnelry)" 0
i=$(ask up apps_only 0.0.0.0/0)
is "programs that choose it" "$(get 198.51.100.7 --interface "$i")" 10.8.0.2; is "others stay direct" "$(ip route get 198.51.100.7 | grep -c tunnelry)" 0
ask down >/dev/null
# from here on the test network is the way to the internet
ip route replace default via 192.0.2.1 dev c0
i=$(ask up full 0.0.0.0/0)
is "all traffic" "$(get 198.51.100.7)" 10.8.0.2
echo "resolv.conf -> $(readlink -f /etc/resolv.conf)"
is "names through the tunnel" "$(getent ahostsv4 name.tunnelry.test | awk 'NR==1{print $1}')" 10.9.0.1
systemctl restart tunnelry-test; sleep 1
is "survives a restart of the helper" "$(ask status) $(get 198.51.100.7)" "$i 10.8.0.2"
ip route replace default via 192.0.2.254 dev c0; sleep 6
is "follows a new network" "$(ip route show 192.0.2.1 | grep -c 'via 192.0.2.254') $(get 198.51.100.7)" "1 10.8.0.2"
if [ "$(readlink -f /etc/resolv.conf)" = /etc/resolv.conf ]; then echo "nameserver 192.0.2.53" > /etc/resolv.conf; sleep 6; is "DNS is kept" "$(cat /etc/resolv.conf)" "nameserver 10.9.0.53"; fi
pkill -f "engine $i"; sleep 7
is "engine crashed: cleaned up" "$(ask status) $(ip rule | grep -c tunnelry) $(resolvectl dns 2>/dev/null | grep -c 10.9.0.53)" "none 0 0"
is "direct again" "$(get 198.51.100.7)" 192.0.2.9
i=$(ask up split 10.9.0.1/32); /usr/local/libexec/tunnelry-test --down-all
is "everything off before removal" "$(ask status) $(ip rule | grep -c tunnelry)" "none 0"
# the real default route is still there, with a higher metric
ip route del default dev c0; is "the real network is back" "$(ip route show default | head -1)" "$real"
is "no key in log or state" "$({ journalctl -u tunnelry-test; cat /var/lib/tunnelry/*; } | grep -cF "$CK")" 0
[ $failed = 0 ] || journalctl -u tunnelry-test --no-pager | tail -30
exit $failed

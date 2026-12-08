#!/usr/bin/env bash
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
router=raspap-tor-router
client=raspap-tor-client
uplink=raspap-tor-uplink
work=$(mktemp -d)
cleanup() {
    for ns in "$router" "$client" "$uplink"; do
        if ip netns list | cut -d' ' -f1 | grep -Fxq "$ns"; then
            for pid in $(ip netns pids "$ns"); do kill "$pid" 2>/dev/null || true; done
            ip netns del "$ns"
        fi
    done
    rm -rf -- "$work"
}
trap cleanup EXIT
report_failure() {
    echo "Routing check failed at line $1: $2" >&2
    ip netns exec "$router" nft list ruleset >&2 || true
    for ns in "$router" "$client" "$uplink"; do
        ip -n "$ns" -6 address show >&2
        ip -n "$ns" -6 route show >&2
        ip -n "$ns" -6 neigh show >&2
    done
    for log in "$work"/*.log; do
        if [[ -f $log ]]; then cat "$log" >&2; fi
    done
}
trap 'report_failure "$LINENO" "$BASH_COMMAND"' ERR

for ns in "$router" "$client" "$uplink"; do
    ip netns add "$ns"
    ip -n "$ns" link set lo up
done
ip link add ap0 netns "$router" type veth peer name client0 netns "$client"
ip link add tailscale0 netns "$router" type veth peer name uplink0 netns "$uplink"
ip -n "$client" link set client0 address 02:00:00:00:00:02
ip -n "$router" link set ap0 address 02:00:00:00:00:01
ip -n "$router" link set tailscale0 address 02:00:00:00:01:01
ip -n "$uplink" link set uplink0 address 02:00:00:00:01:02
for ns in "$router" "$client" "$uplink"; do
    ip netns exec "$ns" sysctl -qw net.ipv6.conf.all.disable_ipv6=0
done
ip -n "$router" address add 10.77.0.1/24 dev ap0
ip -n "$router" address add 192.168.77.1/24 dev tailscale0
ip -n "$client" address add 10.77.0.2/24 dev client0
ip -n "$uplink" address add 192.168.77.2/24 dev uplink0
ip -n "$router" address add fd77::1/64 dev ap0 nodad
ip -n "$router" address add fd78::1/64 dev tailscale0 nodad
ip -n "$client" address add fd77::2/64 dev client0 nodad
ip -n "$uplink" address add fd78::2/64 dev uplink0 nodad
ip -n "$router" link set ap0 up
ip -n "$router" link set tailscale0 up
ip -n "$client" link set client0 up
ip -n "$uplink" link set uplink0 up
ip -n "$client" route add default via 10.77.0.1
ip -n "$uplink" route add 10.77.0.0/24 via 192.168.77.1
ip -n "$client" -6 route add fd78::/64 via fd77::1
ip -n "$uplink" -6 route add fd77::/64 via fd78::1
ip netns exec "$router" sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
ip -n "$client" -6 neigh replace fd77::1 lladdr 02:00:00:00:00:01 nud permanent dev client0
ip -n "$router" -6 neigh replace fd77::2 lladdr 02:00:00:00:00:02 nud permanent dev ap0
ip -n "$router" -6 neigh replace fd78::2 lladdr 02:00:00:00:01:02 nud permanent dev tailscale0
ip -n "$uplink" -6 neigh replace fd78::1 lladdr 02:00:00:00:01:01 nud permanent dev uplink0

mkdir "$work/direct" "$work/tor"
printf 'direct\n' > "$work/direct/index.html"
printf 'tor\n' > "$work/tor/index.html"
ip netns exec "$uplink" python3 -m http.server 8080 --bind 0.0.0.0 --directory "$work/direct" >"$work/uplink.log" 2>&1 &
ip netns exec "$router" python3 -m http.server 19040 --bind 0.0.0.0 --directory "$work/tor" >"$work/tor.log" 2>&1 &
tor_pid=$!
ip netns exec "$router" python3 -m http.server 8000 --bind 0.0.0.0 --directory "$work/direct" >"$work/router.log" 2>&1 &
ip netns exec "$uplink" python3 -m http.server 8081 --bind :: --directory "$work/direct" >"$work/uplink6.log" 2>&1 &
ip netns exec "$router" python3 -c 'import socket; s=socket.socket(type=socket.SOCK_DGRAM); s.bind(("0.0.0.0",19053)); _, peer=s.recvfrom(1024); s.sendto(b"tor-dns",peer)' &
ip netns exec "$uplink" python3 -c 'import socket; s=socket.socket(type=socket.SOCK_DGRAM); s.bind(("0.0.0.0",8082)); _, peer=s.recvfrom(1024); s.sendto(b"direct-udp",peer)' &
sleep 1

get() {
    ip netns exec "$client" curl --noproxy '*' -fsS --max-time 3 "$1"
}

configure() {
    ip netns exec "$router" python3 - "$root/libexec" "$1" "$2" "$3" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
import gateway
mode, client, prefix = sys.argv[2:]
gateway.apply_rules(gateway.normalize({
    "mode": mode, "interface": "ap0", "clients": [client] if client else [],
    "tailnet": [prefix] if prefix else [],
}))
PY
}

echo 'Testing ordinary forwarding'
configure off '' ''
test "$(get http://192.168.77.2:8080/)" = direct
test "$(get 'http://[fd78::2]:8081/')" = direct
if get http://10.77.0.1:19040/; then exit 1; fi

echo 'Testing selected device routing'
configure selected 02:00:00:00:00:03 ''
test "$(get http://192.168.77.2:8080/)" = direct
configure selected 02:00:00:00:00:02 ''
test "$(get http://192.168.77.2:8080/)" = tor
test "$(get http://10.77.0.1:8000/)" = direct
if get 'http://[fd78::2]:8081/'; then exit 1; fi
ip netns exec "$client" python3 - <<'PY'
import socket
s = socket.socket(type=socket.SOCK_DGRAM)
s.settimeout(1)
s.sendto(b"query", ("192.168.77.2", 53))
assert s.recv(1024) == b"tor-dns"
s.sendto(b"query", ("192.168.77.2", 8082))
try:
    s.recv(1024)
except TimeoutError:
    pass
else:
    raise AssertionError("UDP escaped from a selected client")
PY

echo 'Testing Tailscale exceptions and the Tor-down policy'
configure all '' '192.168.77.2/32'
test "$(get http://192.168.77.2:8080/)" = direct
configure all '' ''
kill "$tor_pid"
wait "$tor_pid" || true
if get http://192.168.77.2:8080/; then exit 1; fi
configure off '' ''
test "$(get http://192.168.77.2:8080/)" = direct
echo 'Verified client selection, TCP and DNS redirection, IPv6/UDP blocking, Tailscale scope and Tor shutdown.'

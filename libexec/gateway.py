"""Manage Tor forwarding for a single routed RaspAP hotspot."""
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile

STATE = Path("/var/lib/raspap-tor-gateway")
POLICY = STATE / "policy.json"
HOSTAPD = Path("/etc/hostapd/hostapd.conf")
LEASES = Path("/var/lib/misc/dnsmasq.leases")
TOR_RUN = Path("/run/raspap-tor-gateway")
NFT = "/usr/sbin/nft"
IP = "/usr/sbin/ip"
IW = "/usr/sbin/iw"
SYSTEMCTL = "/usr/bin/systemctl"
SERVICE = "raspap-tor-gateway.service"
TABLE = "raspap_tor_gateway"
TRANS_PORT = 19040
DNS_PORT = 19053
MODES = {"off", "selected", "all"}
MAC = re.compile(r"(?:[a-f0-9]{2}:){5}[a-f0-9]{2}")
INTERFACE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}")
TAILNET_RANGES = tuple(map(ipaddress.IPv4Network, (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
)))


def run(*command, data=None, check=True):
    result = subprocess.run(command, input=data, text=True, capture_output=True,
                            timeout=5, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
    if check and result.returncode:
        raise ValueError(result.stderr.strip()[:800] or f"{Path(command[0]).name} failed.")
    return result


def normalize(data):
    if not isinstance(data, dict):
        raise ValueError("Invalid gateway settings.")
    mode = data.get("mode")
    interface = data.get("interface", "")
    if not isinstance(mode, str) or mode not in MODES:
        raise ValueError("Choose a valid routing mode.")
    if not isinstance(interface, str) or (interface and not INTERFACE.fullmatch(interface)):
        raise ValueError("Invalid hotspot interface.")
    if mode != "off" and not interface:
        raise ValueError("A routed hotspot is required.")
    clients = data.get("clients", [])
    if not isinstance(clients, list) or len(clients) > 256 or any(
        not isinstance(mac, str) or not MAC.fullmatch(mac) for mac in clients
    ):
        raise ValueError("Invalid client list.")
    if mode == "selected" and not clients:
        raise ValueError("Select at least one device or use Off.")
    prefixes = data.get("tailnet", [])
    if not isinstance(prefixes, list) or len(prefixes) > 32:
        raise ValueError("Enter up to 32 Tailscale destinations.")
    networks = []
    for prefix in prefixes:
        if not isinstance(prefix, str):
            raise ValueError("Invalid Tailscale destination.")
        try:
            network = ipaddress.IPv4Network(prefix, strict=True)
        except ValueError as exc:
            raise ValueError(f"Invalid IPv4 destination: {prefix[:80]}.") from exc
        if not any(network.subnet_of(allowed) for allowed in TAILNET_RANGES):
            raise ValueError("Tailscale exceptions must be private or Tailscale IPv4 ranges.")
        networks.append(network)
    return {
        "mode": mode, "interface": interface, "clients": sorted(set(clients)),
        "tailnet": [str(network) for network in ipaddress.collapse_addresses(networks)],
    }


def saved_policy():
    try:
        return normalize(json.loads(POLICY.read_text()))
    except FileNotFoundError:
        return normalize({"mode": "off"})


def hotspot():
    try:
        settings = dict(
            line.strip().split("=", 1) for line in HOSTAPD.read_text().splitlines()
            if "=" in line and not line.lstrip().startswith("#")
        )
    except FileNotFoundError:
        return "", "RaspAP's hostapd configuration was not found."
    interface = settings.get("interface", "")
    if not INTERFACE.fullmatch(interface):
        return "", "RaspAP's hotspot interface was not found."
    if settings.get("bridge") or Path(f"/sys/class/net/{interface}/master").exists():
        return interface, "Tor Gateway requires a routed hotspot. Disable bridged AP mode."
    links = run(IP, "-j", "-4", "address", "show", "dev", interface, check=False)
    wireless = run(IW, "dev", interface, "info", check=False)
    if links.returncode or wireless.returncode or not re.search(r"^\s*type AP\s*$", wireless.stdout, re.M):
        return interface, "Start the hotspot before enabling Tor routing."
    if not any(link.get("addr_info") for link in json.loads(links.stdout)):
        return interface, "The hotspot needs an IPv4 address."
    return interface, None


def devices(interface, configured):
    active = set()
    neighbors = {}
    if interface:
        stations = run(IW, "dev", interface, "station", "dump", check=False)
        active = set(re.findall(r"^Station ((?:[a-f0-9]{2}:){5}[a-f0-9]{2})\s", stations.stdout, re.M))
        entries = run(IP, "-j", "-4", "neigh", "show", "dev", interface, check=False)
        if not entries.returncode:
            neighbors = {entry.get("lladdr"): entry.get("dst") for entry in json.loads(entries.stdout)}

    leases = {}
    try:
        for line in LEASES.read_text(errors="replace").splitlines():
            fields = line.split()
            if len(fields) >= 4:
                leases[fields[1].lower()] = (fields[2], fields[3] if fields[3] != "*" else "")
    except FileNotFoundError:
        pass

    return [
        {"mac": mac, "connected": mac in active, "selected": mac in configured,
         "name": leases.get(mac, ("", ""))[1],
         "address": neighbors.get(mac) or leases.get(mac, ("", ""))[0]}
        for mac in sorted(active | set(configured), key=lambda mac: (mac not in active, mac))
    ]


def fingerprint(policy):
    data = json.dumps(policy, sort_keys=True).encode()
    return "tor-gateway-" + hashlib.sha256(data).hexdigest()[:16]


def rules(policy):
    active = policy["mode"] != "off"
    selected = f'iifname "{policy["interface"]}"'
    if policy["mode"] == "selected":
        selected += " ether saddr @clients"
    prefixes = policy["tailnet"]
    lines = [
        f"table inet {TABLE} {{", f' comment "{fingerprint(policy)}"',
    ]
    if policy["mode"] == "selected":
        lines.append(" set clients { type ether_addr; elements = { " + ", ".join(policy["clients"]) + " }; }")
    if prefixes:
        lines.append(" set tailnet { type ipv4_addr; flags interval; elements = { " + ", ".join(prefixes) + " }; }")

    lines += [" chain redirect_clients {", "  type nat hook prerouting priority -110; policy accept;"]
    if active:
        lines += [
            f"  {selected} meta nfproto ipv4 udp dport 53 redirect to :{DNS_PORT}",
            f"  {selected} tcp dport 53 return",
        ]
        if prefixes:
            lines.append(f"  {selected} ip daddr @tailnet return")
        lines.append(f"  {selected} meta nfproto ipv4 fib daddr type != local meta l4proto tcp redirect to :{TRANS_PORT}")

    lines += [" }", " chain guard_input {", "  type filter hook input priority -5; policy accept;"]
    if active:
        lines += [
            f"  {selected} meta nfproto ipv4 ct status dnat tcp dport {TRANS_PORT} return",
            f"  {selected} meta nfproto ipv4 ct status dnat udp dport {DNS_PORT} return",
            f"  {selected} tcp dport 53 drop",
            f"  {selected} udp dport 53 drop",
        ]
    lines += [
        f"  tcp dport {TRANS_PORT} drop", f"  udp dport {DNS_PORT} drop",
        " }", " chain guard_forward {", "  type filter hook forward priority -5; policy accept;",
    ]
    if active:
        if prefixes:
            lines += [
                f"  {selected} tcp dport 53 drop",
                f"  {selected} udp dport 53 drop",
                f'  {selected} ip daddr @tailnet oifname "tailscale0" return',
            ]
        lines.append(f"  {selected} counter drop")
    return "\n".join(lines + [" }", "}", ""])


def apply_rules(policy):
    # One transaction replaces only our table. Existing firewall and VPN chains stay loaded.
    run(NFT, "-f", "-", data=f"add table inet {TABLE}\ndelete table inet {TABLE}\n" + rules(policy))


def save(policy):
    with tempfile.NamedTemporaryFile(mode="w", dir=STATE, delete=False) as pending:
        path = Path(pending.name)
        try:
            json.dump(policy, pending)
            pending.flush()
            os.fsync(pending.fileno())
            apply_rules(policy)
            try:
                path.replace(POLICY)
            except OSError:
                apply_rules(saved_policy())
                raise
            directory = os.open(STATE, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            path.unlink(missing_ok=True)


def tor_progress():
    try:
        cookie = (TOR_RUN / "control.authcookie").read_bytes()
        with socket.socket(socket.AF_UNIX) as control:
            control.settimeout(1)
            control.connect(str(TOR_RUN / "control"))
            control.sendall(f"AUTHENTICATE {cookie.hex()}\r\nGETINFO status/bootstrap-phase\r\nQUIT\r\n".encode())
            with control.makefile("rb") as response:
                for line in response:
                    match = re.search(rb"^250-status/bootstrap-phase=.+ PROGRESS=(\d{1,3})(?: |\r)", line)
                    if match:
                        return int(match[1])
    except OSError:
        pass
    return None


def status():
    policy = saved_policy()
    interface, issue = hotspot()
    current = run(NFT, "list", "table", "inet", TABLE, check=False)
    loaded = current.returncode == 0 and fingerprint(policy) in current.stdout
    if policy["mode"] != "off" and policy["interface"] != interface:
        issue = "The hotspot interface changed. Reapply settings before relying on Tor routing."
        loaded = False
    progress = tor_progress() if policy["mode"] != "off" else None
    state = "Off"
    if policy["mode"] != "off":
        if not loaded or issue:
            state = "Routing needs attention"
        elif run(SYSTEMCTL, "is-active", SERVICE, check=False).returncode:
            state = "Tor is offline"
        elif progress == 100:
            state = "Connected"
        else:
            state = "Connecting"
    return {"policy": policy, "interface": interface, "issue": issue, "loaded": loaded,
            "state": state, "progress": progress, "devices": devices(interface, policy["clients"])}


def web():
    request = json.loads(sys.stdin.buffer.read(32769))
    if not isinstance(request, dict):
        raise ValueError("Invalid request.")
    action = request.get("action")
    if action == "status":
        return status()
    if action != "save":
        raise ValueError("Invalid action.")
    interface, issue = hotspot()
    request["interface"] = interface
    policy = normalize(request)
    if policy["mode"] != "off" and issue:
        raise ValueError(issue)
    save(policy)
    operation = "stop" if policy["mode"] == "off" else "start"
    result = run(SYSTEMCTL, "--no-block", operation, SERVICE, check=False)
    if result.returncode:
        raise ValueError("Routing saved, but systemd could not change Tor's state. Check the service log.")
    return {"message": "Tor routing settings saved."}


def main():
    if sys.argv[1:] == ["enabled"]:
        return int(saved_policy()["mode"] == "off")
    with (STATE / "policy.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if sys.argv[1:] == ["restore"]:
            apply_rules(saved_policy())
        elif sys.argv[1:] == ["web"]:
            print(json.dumps(web()))
        else:
            raise ValueError("Invalid gateway command.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        if sys.argv[1:] == ["web"]:
            print(json.dumps({"error": str(error)}))
        else:
            print(error, file=sys.stderr)
        sys.exit(1)

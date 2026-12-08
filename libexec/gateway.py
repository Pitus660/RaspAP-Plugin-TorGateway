"""Manage Tor forwarding for a single routed RaspAP hotspot."""
from collections import Counter
from contextlib import contextmanager
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import socket
import stat
import subprocess
import sys
import tempfile
import time

STATE = Path("/var/lib/raspap-tor-gateway")
POLICY = STATE / "policy.json"
HOSTAPD = Path("/etc/hostapd/hostapd.conf")
LEASES = Path("/var/lib/misc/dnsmasq.leases")
TOR_RUN = Path("/run/raspap-tor-gateway")
NFT = "/usr/sbin/nft"
IP = "/usr/sbin/ip"
IW = "/usr/sbin/iw"
SYSTEMCTL = "/usr/bin/systemctl"
JOURNALCTL = "/usr/bin/journalctl"
CURL = "/usr/bin/curl"
SERVICE = "raspap-tor-gateway.service"
FIREWALL_SERVICE = "raspap-tor-gateway-firewall.service"
TABLE = "raspap_tor_gateway"
TRANS_PORT = 19040
DNS_PORT = 19053
MODES = {"off", "selected", "all"}
MAC = re.compile(r"(?:[a-f0-9]{2}:){5}[a-f0-9]{2}")
INTERFACE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}")
RELAY = re.compile(r"\$([a-fA-F0-9]{40})(?:[~=]([a-zA-Z0-9]{1,19}))?")
COUNTRY = re.compile(r"[a-zA-Z]{2}")
PUBLIC_CIRCUITS = {"GENERAL", "CONFLUX_LINKED", "CONFLUX_UNLINKED"}
COUNTRY_CATALOG = "https://onionoo.torproject.org/details?type=relay&fields=fingerprint,country"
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


def control_reply(response):
    remaining = 512 * 1024

    def line():
        nonlocal remaining
        raw = response.readline(remaining + 1)
        remaining -= len(raw)
        if remaining < 0 or not raw.endswith(b"\r\n"):
            raise ValueError("Incomplete or oversized reply from Tor.")
        return raw[:-2].decode("utf-8", errors="replace")

    items = []
    while True:
        header = line()
        if not re.match(r"^[0-9]{3}[ +\-]", header):
            raise ValueError("Invalid reply from Tor.")
        code = int(header[:3])
        separator = header[3]
        items.append(header[4:])
        if separator == " ":
            return code, items
        if separator == "+":
            for entry in iter(line, "."):
                items.append(entry[1:] if entry.startswith("..") else entry)


@contextmanager
def tor_controller():
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(TOR_RUN / "control.authcookie", flags), "rb") as auth:
        metadata = os.fstat(auth.fileno())
        tor_user = pwd.getpwnam("debian-tor")
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != tor_user.pw_uid:
            raise ValueError("Invalid Tor control cookie.")
        cookie = auth.read(33)
    if len(cookie) != 32:
        raise ValueError("Invalid Tor control cookie.")

    with socket.socket(socket.AF_UNIX) as control:
        control.settimeout(1)
        control.connect(str(TOR_RUN / "control"))
        with control.makefile("rb") as response:
            control.sendall(f"AUTHENTICATE {cookie.hex()}\r\n".encode())
            if control_reply(response)[0] != 250:
                raise ValueError("Could not authenticate to the Tor control socket.")
            def command(request):
                control.sendall(f"{request}\r\n".encode())
                code, items = control_reply(response)
                if code != 250:
                    raise ValueError(f"Tor rejected the request (control status {code}).")
                return items

            yield command


def tor_command(command):
    with tor_controller() as send:
        return send(command)


def bootstrap_progress(items):
    for item in items:
        if item.startswith("status/bootstrap-phase="):
            match = re.search(r"\bPROGRESS=(\d{1,3})\b", item)
            if match:
                return int(match[1])
    return None


def tor_progress():
    try:
        return bootstrap_progress(tor_command("GETINFO status/bootstrap-phase"))
    except (OSError, ValueError):
        return None


def parse_circuits(items):
    circuits = []
    for item in items:
        fields = item.split()
        if len(fields) < 2 or not fields[0].isascii() or not fields[0].isdigit():
            continue
        metadata = dict(field.split("=", 1) for field in fields[2:] if not field.startswith("$") and "=" in field)
        relays = []
        if len(fields) > 2 and fields[2].startswith("$"):
            for entry in fields[2].split(","):
                match = RELAY.fullmatch(entry)
                if match is None:
                    relays = []
                    break
                identity, name = match.groups()
                relays.append({"fingerprint": identity.upper(), "name": name or ""})
        purpose = metadata.get("PURPOSE", "")
        is_public_path = purpose in PUBLIC_CIRCUITS and len(relays) >= 3 and not (
            {"IS_INTERNAL", "ONEHOP_TUNNEL"} & set(metadata.get("BUILD_FLAGS", "").split(","))
        )
        circuits.append({"id": fields[0], "status": fields[1], "purpose": purpose,
                         "public_path": is_public_path, "relays": relays})
    return sorted(circuits, key=lambda circuit: int(circuit["id"]), reverse=True)


def control_value(items, key):
    prefix = key + "="
    return next((item[len(prefix):] for item in items if item.startswith(prefix)), "")


def relay_details(command, identity, geoip):
    addresses = []
    country = None
    try:
        for line in command("GETINFO ns/id/" + identity):
            fields = line.split()
            # Microdescriptor and plain consensuses both end the r line with IP ORPort DirPort.
            if fields[:1] == ["r"] and len(fields) >= 8:
                addresses.append(str(ipaddress.IPv4Address(fields[-3])))
            elif len(fields) == 2 and fields[0] == "a" and fields[1].startswith("["):
                addresses.append(str(ipaddress.IPv6Address(fields[1][1:].split("]", 1)[0])))
        if geoip and addresses:
            key = "ip-to-country/" + addresses[0]
            code = control_value(command("GETINFO " + key), key)
            if COUNTRY.fullmatch(code):
                country = code.upper()
    except ValueError:
        pass
    return {"addresses": addresses, "country": country}


def catalog_countries():
    # This fixed public catalog request does not include any circuit, relay, or client data.
    cache = STATE / "relay-countries.json"
    try:
        previous = json.loads(cache.read_text())
    except (OSError, ValueError):
        previous = {}
    now = int(time.time())
    if previous.get("refresh_after", 0) > now:
        return previous["countries"]

    countries = previous.get("countries", {})
    retry = 300
    try:
        response = run(CURL, "--disable", "--proto", "=https", "--fail", "--silent", "--show-error",
                       "--max-time", "4", "--max-filesize", "2097152", COUNTRY_CATALOG)
        records = json.loads(response.stdout)["relays"]
        current = {}
        for record in records:
            identity = record.get("fingerprint", "")
            country = record.get("country", "")
            if re.fullmatch(r"[a-fA-F0-9]{40}", identity) and COUNTRY.fullmatch(country):
                current[identity.upper()] = country.upper()
        if current:
            countries, retry = current, 43200
    except (KeyError, TypeError, AttributeError, ValueError, OSError, subprocess.SubprocessError):
        pass

    with tempfile.NamedTemporaryFile(mode="w", dir=STATE, delete=False) as pending:
        path = Path(pending.name)
        try:
            json.dump({"refresh_after": now + retry, "countries": countries}, pending)
            pending.close()
            path.replace(cache)
        finally:
            path.unlink(missing_ok=True)
    return countries


def active_streams(items):
    # Destinations from stream-status are intentionally discarded.
    return Counter(parts[2] for line in items if len(parts := line.split(maxsplit=3)) >= 3
                   and parts[1] == "SUCCEEDED" and parts[2] != "0")


def highlight_exits(circuits, streams):
    exits = [circuit for circuit in circuits if circuit["public_path"] and circuit["status"] == "BUILT"]
    for circuit in circuits:
        circuit["streams"] = streams[circuit["id"]]
    exits.sort(key=lambda circuit: circuit["streams"], reverse=True)
    in_use = [circuit for circuit in exits if circuit["streams"]]
    return exits, in_use or exits, bool(in_use)


def circuit_status():
    if saved_policy()["mode"] == "off":
        return {"progress": None, "circuits": [], "issue": "Tor routing is off."}
    details = {}
    try:
        with tor_controller() as command:
            items = command("GETINFO status/bootstrap-phase circuit-status")
            progress = bootstrap_progress(items)
            circuits = parse_circuits(items)
            streams = active_streams(command("GETINFO stream-status")) if progress == 100 else Counter()
            exits, featured, in_use = highlight_exits(circuits, streams)
            # Resolve exit paths first, then other paths. Deduplicate shared relays.
            identities = dict.fromkeys(relay["fingerprint"] for circuit in exits + circuits for relay in circuit["relays"])
            if identities:
                key = "ip-to-country/ipv4-available"
                geoip = control_value(command("GETINFO " + key), key) == "1"
                for identity in identities:
                    details[identity] = relay_details(command, identity, geoip)
    except OSError:
        return {"progress": None, "circuits": [], "issue": "Tor's control socket is unavailable. Check Logs."}
    if any(not detail["country"] for detail in details.values()):
        try:
            fallback = catalog_countries()
        except OSError:
            fallback = {}
    else:
        fallback = {}
    for circuit in circuits:
        for relay in circuit["relays"]:
            identity = relay["fingerprint"]
            relay.update(details[identity])
            relay["country"] = relay["country"] or fallback.get(identity)
    return {"progress": progress, "circuits": circuits, "exits": exits, "featured": featured,
            "in_use": in_use, "issue": None}


def new_circuit():
    if saved_policy()["mode"] == "off" or tor_progress() != 100:
        raise ValueError("Wait for Tor to connect before requesting a new circuit.")
    try:
        tor_command("SIGNAL NEWNYM")
    except OSError as error:
        raise ValueError("Tor's control socket is unavailable. Check Logs.") from error
    return {"message": "New circuit requested for future connections."}


def service_logs(limit=100):
    if type(limit) is not int or not 1 <= limit <= 500:
        raise ValueError("Choose between 1 and 500 journal entries.")
    journal = run(JOURNALCTL, "--no-pager", "--quiet", "--output=json",
                  "--output-fields=__REALTIME_TIMESTAMP,PRIORITY,MESSAGE,_SYSTEMD_UNIT,UNIT",
                  f"--lines={limit}", "--unit", SERVICE, "--unit", FIREWALL_SERVICE)
    entries = []
    for line in journal.stdout.splitlines():
        record = json.loads(line)
        message = record.get("MESSAGE")
        unit = record.get("UNIT") or record.get("_SYSTEMD_UNIT")
        timestamp = record.get("__REALTIME_TIMESTAMP")
        priority = record.get("PRIORITY")
        entries.append({
            "timestamp": int(timestamp) // 1000 if isinstance(timestamp, str) and timestamp.isdecimal() else None,
            "priority": int(priority) if isinstance(priority, str) and re.fullmatch(r"[0-7]", priority) else None,
            "service": "Firewall" if unit == FIREWALL_SERVICE else "Tor Gateway",
            "message": message if isinstance(message, str) else "[Non-text or oversized journal entry]",
        })
    return {"entries": entries}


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


@contextmanager
def policy_lock():
    with (STATE / "policy.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def web():
    request = json.loads(sys.stdin.buffer.read(32769))
    if not isinstance(request, dict):
        raise ValueError("Invalid request.")
    action = request.get("action")
    if action == "status":
        return status()
    if action == "circuits":
        return circuit_status()
    if action == "logs":
        return service_logs(request.get("limit", 100))
    with policy_lock():
        if action == "new-circuit":
            return new_circuit()
        if action != "save":
            raise ValueError("Invalid action.")
        interface, issue = hotspot()
        request["interface"] = interface
        if request.get("mode") in ("off", "all"):
            request["clients"] = saved_policy()["clients"]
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
    if sys.argv[1:] == ["restore"]:
        with policy_lock():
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

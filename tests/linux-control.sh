#!/usr/bin/env bash
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
work=$(mktemp -d)
cleanup() {
    if [[ -s $work/pid ]]; then kill "$(cat "$work/pid")" 2>/dev/null || true; fi
    rm -rf -- "$work"
}
trap cleanup EXIT

chown debian-tor:debian-tor "$work"
install -o debian-tor -g debian-tor -m 0600 /dev/null "$work/empty-torrc"
runuser -u debian-tor -- /usr/bin/tor --defaults-torrc "$work/empty-torrc" -f "$work/empty-torrc" \
    --DisableNetwork 1 --SocksPort 0 --DataDirectory "$work" \
    --ControlSocket "$work/control" --CookieAuthentication 1 \
    --CookieAuthFile "$work/control.authcookie" --RunAsDaemon 1 --PidFile "$work/pid"

python3 -B - "$root/libexec" "$work" <<'PY'
from pathlib import Path
import sys
sys.path.insert(0, sys.argv[1])
import gateway

gateway.TOR_RUN = Path(sys.argv[2])
items = gateway.tor_command("GETINFO status/bootstrap-phase circuit-status")
assert gateway.bootstrap_progress(items) == 0
assert gateway.parse_circuits(items) == []
assert gateway.tor_command("SIGNAL NEWNYM") == ["OK"]
assert isinstance(gateway.service_logs()["entries"], list)
PY

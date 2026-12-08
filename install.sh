#!/usr/bin/env bash
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C

source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
webroot=/var/www/html
libexec=/usr/local/libexec
runtime=/usr/local/share/raspap-tor-gateway
state=/var/lib/raspap-tor-gateway
sudoers=/etc/sudoers.d/093_raspap_tor_gateway

if [[ $# -eq 2 && $1 == --webroot ]]; then
    webroot=$2
elif [[ $# -ne 0 ]]; then
    echo 'Usage: sudo bash install.sh [--webroot /var/www/html]' >&2
    exit 2
fi
if [[ $EUID -ne 0 || ! -d /run/systemd/system ]]; then
    echo 'Run this installer with sudo on the Debian or Raspberry Pi OS host.' >&2
    exit 1
fi
if [[ ! -f $webroot/src/RaspAP/Plugins/PluginInterface.php || ! -f $webroot/includes/CSRF.php ]]; then
    echo "A compatible RaspAP installation was not found in $webroot." >&2
    exit 1
fi
if [[ ! -f /etc/hostapd/hostapd.conf ]]; then
    echo 'Configure the RaspAP hotspot before installing Tor Gateway.' >&2
    exit 1
fi
for binary in /usr/bin/tor /usr/sbin/nft /usr/sbin/iw /usr/sbin/ip /usr/bin/python3 /usr/bin/php /usr/bin/git /usr/bin/curl /usr/bin/sudo /usr/sbin/visudo; do
    if [[ ! -x $binary ]]; then
        printf 'Missing %s. Install the dependencies listed in README.md.\n' "$binary" >&2
        exit 1
    fi
done
id www-data >/dev/null
id debian-tor >/dev/null
plugin_dir=$webroot/plugins/TorGateway
if [[ -L $plugin_dir || -L $state || -L $runtime || $source_dir -ef $plugin_dir ]]; then
    echo 'Install from a separate clone using regular directories for the plugin and its state.' >&2
    exit 1
fi

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cat > "$work/sudoers" <<'EOF'
www-data ALL=(root) NOPASSWD: /usr/bin/python3 -I /usr/local/share/raspap-tor-gateway/current/libexec/gateway.py web, /usr/local/libexec/raspap-tor-gateway-update ""
EOF
/usr/sbin/visudo -cf "$work/sudoers"
install -d -o root -g root -m 0700 "$state"
install -D -o root -g root -m 0755 "$source_dir/libexec/update.sh" "$libexec/raspap-tor-gateway-update"
"$libexec/raspap-tor-gateway-update" --install-local "$source_dir"

for unit in raspap-tor-gateway-firewall.service raspap-tor-gateway.service; do
    install -o root -g root -m 0644 "$source_dir/config/$unit" "/etc/systemd/system/$unit"
done
systemctl daemon-reload
systemctl enable raspap-tor-gateway-firewall.service raspap-tor-gateway.service
systemctl restart raspap-tor-gateway-firewall.service
systemctl start --no-block raspap-tor-gateway.service

install -D -o root -g root -m 0644 "$source_dir/libexec/loader.php" "$plugin_dir/TorGateway.php"
ln -sfn -- "$runtime/current/manifest.json" "$plugin_dir/manifest.json"
install -o root -g root -m 0440 "$work/sudoers" "$sudoers"
echo 'Open Tor Gateway from the RaspAP sidebar. A new installation starts in Off mode.'

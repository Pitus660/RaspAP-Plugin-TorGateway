# RaspAP Tor Gateway

Choose which clients of a routed RaspAP Wi-Fi hotspot use Tor from the RaspAP sidebar. Clients use their existing Wi-Fi connection and browser settings.

## Install on the router

Use a native Raspberry Pi OS or Debian installation with systemd, a routed RaspAP hotspot, and RaspAP authentication enabled. Debian 12 and 13 are the target platforms. Run the initial setup once over SSH.

```bash
sudo apt install --no-install-recommends tor tor-geoipdb nftables iw iproute2 python3 php-cli git curl sudo
git clone https://github.com/Pitus660/RaspAP-Plugin-TorGateway.git
cd RaspAP-Plugin-TorGateway
sudo bash install.sh
```

For RaspAP installed outside `/var/www/html`, pass `--webroot /path/to/raspap` to the installer. The plugin starts in **Off**. It uses its own Tor systemd service and nftables table, so it can coexist with a regular Tor daemon or SOCKS plugin.

## Use from the web panel

1. Open **Tor Gateway → Routing**.
2. Select **Off**, **Selected devices**, or **All hotspot devices**. Choose individual clients in **Selected devices** mode. **All hotspot devices** checks and locks every checkbox. Switching back to **Selected devices** restores the saved selection. Known selections stay visible if a client disconnects.
3. Click **Apply routing**. Refresh the status until Tor shows **Connected**.
4. Open [Tor Check](https://check.torproject.org/) from a selected client and a regular client to compare. For a first check on a phone, make sure it is using this Wi-Fi for Internet access.

The gateway routes IPv4 TCP via Tor and sends ordinary IPv4 UDP DNS queries to Tor. Routed traffic that Tor cannot carry, including IPv6, QUIC, and direct TCP DNS, is blocked for the selected clients. When Tor stops, Internet traffic for those clients stays blocked. Local services hosted on the router remain reachable. Wi-Fi clients on the same layer-2 network can still reach peers according to the hotspot's peer isolation settings.

Use **Tailscale exceptions** for exact private IPv4 addresses or subnets that the router already reaches via `tailscale0`. These destinations can bypass Tor only when Linux is actually forwarding them through that interface. DNS remains subject to Tor policy. The exceptions do not set up Tailscale route advertisement, acceptance, or permissions.

Use **Tor Gateway → About** to check the installed version and install newer plugin versions from this repository. An update keeps the chosen policy and the saved device list.

## Circuits and logs

Open **Tor Gateway → Circuits** as a RaspAP administrator to see the countries of exit relays in use. The first path shows the gateway, each relay's country and advertised IP addresses, and the public internet. Other exit paths are expandable. Relay countries are approximate and come from Tor's local GeoIP data or a cached copy of the public Tor Metrics relay catalog. The catalog request contains no circuit or relay identifiers.

**Request new circuit** asks Tor to use fresh circuits for future connections from devices using the gateway. Existing connections keep their circuits. Tor can rate-limit requests and may pick a relay it has used before.

Open **Tor Gateway → Logs** for recent messages from the Tor Gateway and firewall services. Each row shows browser-local time, severity, and service. Use the service filter and text search to narrow the list, or turn on **Live refresh** to follow new entries.

## Scope and troubleshooting

- The policy attaches to the routed interface from the primary RaspAP hostapd configuration. Select the clients again if their Wi-Fi MAC changes. Reapply the policy if you move the hotspot to a different interface. Bridged AP mode and firewall flow offloading are outside the tested configuration.
- Ordinary mobile data, another Wi-Fi network or router, and apps using a locally hosted proxy are outside this hotspot's routing policy. For browser fingerprinting protection and onion services, use [Tor Browser](https://www.torproject.org/download/) on a regular connection.
- If the UI reports that routing needs attention after reloading another firewall, reapply the settings. A global `nft flush ruleset` also removes the gateway's table.
- For service logs, use `sudo journalctl -u raspap-tor-gateway -u raspap-tor-gateway-firewall -n 50`. The plugin reserves local TCP port 19040 and UDP port 19053 for Tor.
- To return clients to ordinary Internet access, select **Off** and click **Apply routing**. If the panel is unavailable, an administrator can stop and disable both plugin services and remove only the plugin table with `sudo nft delete table inet raspap_tor_gateway`. The last saved policy persists if the services are later re-enabled.

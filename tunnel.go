package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

type Tunnel struct {
	Address, PeerIP, Endpoint, PublicKey, KeyFile string
	ListenPort                                    uint16
	MTU                                           int
	Peers                                         []TunnelPeer
}

type TunnelPeer struct {
	PeerIP, Endpoint, PublicKey string
}

func tunnelEndpoint(s string) (host, port string, err error) {
	host, port, err = net.SplitHostPort(s)
	p, portErr := strconv.ParseUint(port, 10, 16)
	name := strings.TrimSuffix(strings.ToLower(host), ".")
	if err != nil || p == 0 || portErr != nil || strings.HasPrefix(s, "[") ||
		(!v4(host) && (!hostname(name) || strings.Trim(name, "0123456789.") == "")) {
		return "", "", fmt.Errorf("invalid tunnel endpoint")
	}
	return host, strconv.FormatUint(p, 10), nil
}

func (t Tunnel) validatedPeers() ([]TunnelPeer, error) {
	if !v4(t.Address) || !path.MatchString(t.KeyFile) || t.ListenPort == 0 {
		return nil, fmt.Errorf("invalid tunnel address, key file or port")
	}
	if t.MTU != 0 && (t.MTU < 1280 || t.MTU > 1500) {
		return nil, fmt.Errorf("tunnel MTU must be between 1280 and 1500")
	}
	peers := append([]TunnelPeer(nil), t.Peers...)
	if t.Peers == nil {
		peers = []TunnelPeer{{t.PeerIP, t.Endpoint, t.PublicKey}}
	} else if len(peers) == 0 || t.PeerIP != "" || t.Endpoint != "" || t.PublicKey != "" {
		return nil, fmt.Errorf("configure either legacy tunnel peer fields or a nonempty Peers list")
	}
	ips, keys := map[string]bool{}, map[string]bool{}
	for i, p := range peers {
		key, err := base64.StdEncoding.Strict().DecodeString(p.PublicKey)
		if !v4(p.PeerIP) || p.PeerIP == t.Address || ips[p.PeerIP] ||
			err != nil || len(key) != 32 || base64.StdEncoding.EncodeToString(key) != p.PublicKey || keys[p.PublicKey] {
			return nil, fmt.Errorf("invalid or duplicate tunnel peer %d address or public key", i+1)
		}
		ips[p.PeerIP], keys[p.PublicKey] = true, true
		if p.Endpoint != "" {
			host, port, err := tunnelEndpoint(p.Endpoint)
			if err != nil {
				return nil, fmt.Errorf("tunnel peer %d: %w", i+1, err)
			}
			peers[i].Endpoint = host + ":" + port
		}
	}
	return peers, nil
}

const wireGuardLink = `wg_link=$(ip -o link show type wireguard)
case "$wg_link" in *": dexwg0: "*|*": dexwg0@"*) wg_exists=1;; *) wg_exists=0;; esac
`

func renderTunnel(pre, steps *strings.Builder, t Tunnel, reconcile bool) error {
	peers, err := t.validatedPeers()
	if err != nil {
		return err
	}
	fmt.Fprintf(pre, "command -v wg >/dev/null\ntest -r %s\n", t.KeyFile)
	if reconcile {
		pre.WriteString(wireGuardLink)
		pre.WriteString("if [ \"$wg_exists\" = 0 ] && ip link show dev dexwg0 >/dev/null 2>&1; then exit 1; fi\n")
		fmt.Fprintf(pre, `private_key=$(cat %s)
case "$private_key" in *[!A-Za-z0-9+/=]*) echo 'invalid WireGuard private key' >&2; exit 1;; esac
test "${#private_key}" = 44 && printf '%%s\n' "$private_key" | wg pubkey >/dev/null 2>&1 ||
  { echo 'invalid WireGuard private key' >&2; exit 1; }
`, t.KeyFile)
	} else {
		pre.WriteString("if ip link show dexwg0 >/dev/null 2>&1; then exit 1; fi\n")
	}
	var addresses []string
	for i, p := range peers {
		addresses = append(addresses, p.PeerIP, p.PeerIP+"/32")
		fmt.Fprintf(pre, "peer_routes=$(ip -4 route show exact %[1]s/32)\n", p.PeerIP)
		if reconcile {
			pre.WriteString("if [ -n \"$peer_routes\" ]; then\n  non_wg=$(printf '%s\\n' \"$peer_routes\" | grep -Ev ' dev dexwg0( |$)' || true)\n  test \"$wg_exists\" = 1 && test -z \"$non_wg\" || { echo 'WireGuard peer route is in use' >&2; exit 1; }\nfi\n")
		} else {
			pre.WriteString("test -z \"$peer_routes\"\n")
		}
		if p.Endpoint == "" {
			continue
		}
		host, port, _ := tunnelEndpoint(p.Endpoint)
		if v4(host) {
			fmt.Fprintf(pre, "endpoint%d=%s\n", i, p.Endpoint)
		} else {
			fmt.Fprintf(pre, `resolved=$(getent ahostsv4 %[1]s 2>/dev/null || getent hosts %[1]s) || {
  echo 'could not resolve WireGuard endpoint %[1]s to IPv4' >&2; exit 1;
}
address=
while read -r candidate rest; do
  case "$candidate" in
    *[!0-9.]*|0.0.0.0|22[4-9].*|23[0-9].*) continue;;
    *.*.*.*) address=$candidate; break;;
  esac
done <<ENDPOINT
$resolved
ENDPOINT
test -n "$address" || { echo 'no usable IPv4 address for %[1]s' >&2; exit 1; }
endpoint%[2]d="$address:%[3]s"
`, host, i, port)
		}
	}

	mtu := t.MTU
	if mtu == 0 {
		mtu = 1420
	}
	if reconcile {
		steps.WriteString("if [ \"$wg_exists\" = 0 ]; then\nip link add dexwg0 type wireguard\nwgmade=1\nfi\n")
		fmt.Fprintf(steps, "wg syncconf dexwg0 /dev/stdin <<WG\n[Interface]\nPrivateKey = $private_key\nListenPort = %d\n", t.ListenPort)
		for i, p := range peers {
			fmt.Fprintf(steps, "\n[Peer]\nPublicKey = %s\nAllowedIPs = %s/32\n", p.PublicKey, p.PeerIP)
			if p.Endpoint != "" {
				fmt.Fprintf(steps, "Endpoint = $endpoint%d\nPersistentKeepalive = 25\n", i)
			} else {
				steps.WriteString("PersistentKeepalive = 0\n")
			}
		}
		steps.WriteString("WG\n")
		// Keep a legacy point-to-point address while its local and peer IPs are still configured.
		var legacyAddresses []string
		for _, p := range peers {
			legacyAddresses = append(legacyAddresses, t.Address+":"+p.PeerIP+"/32", t.Address+"/32:"+p.PeerIP+"/32")
		}
		fmt.Fprintf(steps, `current_addresses=$(ip -4 -o address show dev dexwg0)
address_present=0
legacy_peer=
while read -r index dev family local peer remote rest; do
  [ "$family" = inet ] || continue
  if [ "$peer" = peer ]; then
    case "$local:$remote" in
      %[2]s) address_present=1; legacy_peer=${remote%%/32}; continue;;
    esac
    ip address del "$local" peer "$remote" dev dexwg0
  elif [ "$local" = %[1]s/32 ]; then
    address_present=1
  else
    ip address del "$local" dev dexwg0
  fi
done <<ADDRESSES
$current_addresses
ADDRESSES
if [ "$address_present" = 0 ]; then ip address add %[1]s/32 dev dexwg0; fi
`, t.Address, strings.Join(legacyAddresses, "|"))
	} else {
		fmt.Fprintf(steps, "ip link add dexwg0 type wireguard\nwgmade=1\nip address add %s/32 dev dexwg0\nwg set dexwg0 listen-port %d private-key %s", t.Address, t.ListenPort, t.KeyFile)
		for i, p := range peers {
			fmt.Fprintf(steps, " peer %s allowed-ips %s/32", p.PublicKey, p.PeerIP)
			if p.Endpoint != "" {
				fmt.Fprintf(steps, " endpoint \"$endpoint%d\" persistent-keepalive 25", i)
			}
		}
		steps.WriteByte('\n')
	}
	fmt.Fprintf(steps, "ip link set dexwg0 mtu %d\nip link set dexwg0 up\n", mtu)
	for _, p := range peers {
		if reconcile {
			fmt.Fprintf(steps, `if [ "$legacy_peer" != %[1]s ] || [ -z "$(ip -4 route show exact %[1]s/32 dev dexwg0)" ]; then
  ip -4 route replace %[1]s/32 dev dexwg0 proto static
fi
`, p.PeerIP)
		} else {
			fmt.Fprintf(steps, "ip -4 route add %s/32 dev dexwg0 proto static\n", p.PeerIP)
		}
	}
	if reconcile {
		fmt.Fprintf(steps, `peer_routes=$(ip -4 route show dev dexwg0 proto static)
while read -r dest rest; do
  case "$dest" in ''|%s) continue;; esac
  ip -4 route del "$dest" dev dexwg0 proto static
done <<ROUTES
$peer_routes
ROUTES
`, strings.Join(addresses, "|"))
	}
	return nil
}

const handshakeTimeout = 3 * time.Minute

func staleTunnelPeers(peers []TunnelPeer, handshakes string, now time.Time) ([]TunnelPeer, error) {
	last := make(map[string]int64)
	for _, line := range strings.Split(strings.TrimSpace(handshakes), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(fields) != 2 {
			return nil, fmt.Errorf("invalid WireGuard handshake output")
		}
		timestamp, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil || timestamp < 0 {
			return nil, fmt.Errorf("invalid WireGuard handshake timestamp")
		}
		last[fields[0]] = timestamp
	}
	var stale []TunnelPeer
	for _, p := range peers {
		host, _, _ := tunnelEndpoint(p.Endpoint)
		if timestamp, installed := last[p.PublicKey]; installed && host != "" && !v4(host) &&
			(timestamp == 0 || now.Unix()-timestamp >= int64(handshakeTimeout/time.Second)) {
			stale = append(stale, p)
		}
	}
	return stale, nil
}

func checkTunnel(t *Tunnel) error {
	if t == nil {
		return fmt.Errorf("check-tunnel requires a tunnel")
	}
	peers, err := t.validatedPeers()
	if err != nil {
		return err
	}
	output, err := exec.Command("wg", "show", "dexwg0", "latest-handshakes").Output()
	if err != nil {
		return fmt.Errorf("read WireGuard handshakes: %w", err)
	}
	stale, err := staleTunnelPeers(peers, string(output), time.Now())
	if err != nil {
		return err
	}
	var failures error
	for _, p := range stale {
		host, port, _ := tunnelEndpoint(p.Endpoint)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
		cancel()
		if err != nil {
			failures = errors.Join(failures, fmt.Errorf("resolve %s: %w", host, err))
			continue
		}
		var addr netip.Addr
		for _, candidate := range addrs {
			candidate = candidate.Unmap()
			if v4(candidate.String()) {
				addr = candidate
				break
			}
		}
		if !addr.IsValid() {
			failures = errors.Join(failures, fmt.Errorf("no usable IPv4 address for %s", host))
			continue
		}
		cmd := exec.Command("wg", "set", "dexwg0", "peer", p.PublicKey, "endpoint", addr.String()+":"+port)
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			failures = errors.Join(failures, fmt.Errorf("refresh %s: %w", host, err))
		}
	}
	return failures
}

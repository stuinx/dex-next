package main

import (
	"encoding/base64"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func testPublicKey(marker byte) string {
	var key [32]byte
	key[0] = marker
	return base64.StdEncoding.EncodeToString(key[:])
}

func testTunnel() Tunnel {
	return Tunnel{Address: "10.77.0.1", PeerIP: "10.77.0.2", Endpoint: "192.0.2.20:51820",
		PublicKey: testPublicKey(1), KeyFile: "/etc/wireguard/dex.key", ListenPort: 51820}
}

func checkScript(t *testing.T, script string, want ...string) {
	t.Helper()
	for _, fragment := range want {
		if !strings.Contains(script, fragment) {
			t.Errorf("script missing %q", fragment)
		}
	}
	cmd := exec.Command("/bin/sh", "-n")
	cmd.Stdin = strings.NewReader(script)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("invalid shell syntax: %v: %s", err, output)
	}
}

func TestTunnelMTUAndMSS(t *testing.T) {
	for _, tc := range []struct {
		name string
		mtu  int
		want string
	}{
		{"default", 0, "1420"},
		{"minimum", 1280, "1280"},
		{"maximum", 1500, "1500"},
		{"negative", -1, ""},
		{"below minimum", 1279, ""},
		{"above maximum", 1501, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tunnel := testTunnel()
			tunnel.MTU = tc.mtu
			for _, reconcile := range []bool{false, true} {
				got, err := renderPlan(Config{Tunnel: &tunnel}, reconcile)
				if tc.want == "" {
					if err == nil {
						t.Fatal("accepted invalid MTU")
					}
					continue
				}
				if err != nil {
					t.Fatal(err)
				}
				checkScript(t, got, "ip link set dexwg0 mtu "+tc.want,
					"type filter hook forward priority 0; policy accept;",
					`oifname "dexwg0" tcp flags & (syn|rst) == syn tcp option maxseg size set rt mtu`)
			}
		})
	}
}

func TestTunnelEndpointValidation(t *testing.T) {
	for _, tc := range []struct {
		address string
		valid   bool
	}{
		{"192.0.2.20:51820", true}, {"Home-01.Example.test.:65535", true}, {"home:1", true},
		{"[192.0.2.20]:51820", false}, {"[2001:db8::1]:51820", false}, {"224.1.1.2:51820", false},
		{"999.0.0.1:51820", false}, {"0.0.0.0:51820", false}, {"host:0", false}, {"host:65536", false},
		{"host", false}, {"host:", false}, {"host:+1", false}, {"-host:53", false},
		{"host..test:53", false}, {"host_.test:53", false}, {strings.Repeat("a", 64) + ":53", false},
		{"host;true:53", false}, {"$(id):53", false}, {"host:53\ntrue", false},
		{"host # comment:53", false}, {"host:53/udp", false}, {"host'quote:53", false},
	} {
		t.Run(tc.address, func(t *testing.T) {
			_, _, err := tunnelEndpoint(tc.address)
			if (err == nil) != tc.valid {
				t.Fatalf("tunnelEndpoint(%q) returned %v", tc.address, err)
			}
		})
	}
}

func TestMultiPeerTunnel(t *testing.T) {
	config := Config{Tunnel: &Tunnel{
		Address: "10.77.0.1", KeyFile: "/etc/wireguard/dex.key", ListenPort: 51820,
		Peers: []TunnelPeer{
			{PeerIP: "10.77.0.2", Endpoint: "home.example.test:51821", PublicKey: testPublicKey(1)},
			{PeerIP: "10.77.0.3", PublicKey: testPublicKey(2)},
		},
	}}
	got, err := plan(config)
	if err != nil {
		t.Fatal(err)
	}
	checkScript(t, got, "getent ahostsv4 home.example.test", `endpoint0="$address:51821"`,
		"peer "+testPublicKey(1)+` allowed-ips 10.77.0.2/32 endpoint "$endpoint0" persistent-keepalive 25`,
		"peer "+testPublicKey(2)+" allowed-ips 10.77.0.3/32",
		"ip -4 route add 10.77.0.3/32 dev dexwg0 proto static")
	got, err = renderPlan(config, true)
	if err != nil {
		t.Fatal(err)
	}
	checkScript(t, got, "wg syncconf dexwg0 /dev/stdin",
		"PublicKey = "+testPublicKey(1)+"\nAllowedIPs = 10.77.0.2/32\nEndpoint = $endpoint0\nPersistentKeepalive = 25",
		"PublicKey = "+testPublicKey(2)+"\nAllowedIPs = 10.77.0.3/32\nPersistentKeepalive = 0",
		"ip -4 route replace 10.77.0.3/32 dev dexwg0 proto static",
		`ip -4 route del "$dest" dev dexwg0 proto static`)

	for _, tc := range []struct {
		name string
		edit func(*Tunnel)
	}{
		{"legacy IP", func(t *Tunnel) { t.PeerIP = "10.77.0.4" }},
		{"legacy endpoint", func(t *Tunnel) { t.Endpoint = "old.example.test:80" }},
		{"legacy key", func(t *Tunnel) { t.PublicKey = testPublicKey(3) }},
		{"duplicate IP", func(t *Tunnel) { t.Peers[1].PeerIP = t.Peers[0].PeerIP }},
		{"duplicate key", func(t *Tunnel) { t.Peers[1].PublicKey = t.Peers[0].PublicKey }},
		{"local IP", func(t *Tunnel) { t.Peers[1].PeerIP = t.Address }},
		{"bad key", func(t *Tunnel) { t.Peers[1].PublicKey = "not-base64" }},
		{"key with newline", func(t *Tunnel) { t.Peers[1].PublicKey += "\n" }},
		{"bad endpoint", func(t *Tunnel) { t.Peers[1].Endpoint = "host&true:51820" }},
		{"empty peers", func(t *Tunnel) { t.Peers = []TunnelPeer{} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tunnel := *config.Tunnel
			tunnel.Peers = append([]TunnelPeer(nil), tunnel.Peers...)
			tc.edit(&tunnel)
			if _, err := plan(Config{Tunnel: &tunnel}); err == nil {
				t.Fatal("accepted invalid peer configuration")
			}
		})
	}
}

func TestStaleTunnelPeers(t *testing.T) {
	peers := []TunnelPeer{
		{Endpoint: "unconnected.example:80", PublicKey: "unconnected"},
		{Endpoint: "stale.example:80", PublicKey: "stale"},
		{Endpoint: "fresh.example:80", PublicKey: "fresh"},
		{Endpoint: "192.0.2.1:80", PublicKey: "numeric"},
		{Endpoint: "absent.example:80", PublicKey: "absent"},
		{PublicKey: "passive"},
	}
	got, err := staleTunnelPeers(peers, "unconnected\t0\nstale\t820\nfresh\t821\nnumeric\t0\npassive\t0\n",
		time.Unix(1000, 0))
	if err != nil || len(got) != 2 || got[0] != peers[0] || got[1] != peers[1] {
		t.Fatalf("got %v, %v", got, err)
	}
	for _, invalid := range []string{"peer", "peer bad", "peer -1"} {
		if _, err := staleTunnelPeers(peers, invalid, time.Unix(1000, 0)); err == nil {
			t.Errorf("accepted malformed handshake %q", invalid)
		}
	}
}

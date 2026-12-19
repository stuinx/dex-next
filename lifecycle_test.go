package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func lifecycleConfig() Config {
	tunnel := testTunnel()
	return Config{
		Tunnel: &tunnel,
		Gateway: &Gateway{
			Source: "192.0.2.0/24", Table: 12000, Priority: 12001,
			Routes: []Route{{Prefix: "198.51.100.0/24", Block: true}},
		},
		Forwards: []Mapping{{Source: "192.0.2.0/24", Listen: "192.0.2.7", Target: "10.77.0.2",
			Protocol: "tcp", Port: 443, TargetPort: 8443}},
	}
}

func TestRenderLifecycleScripts(t *testing.T) {
	config := lifecycleConfig()
	first, err := plan(config)
	if err != nil {
		t.Fatal(err)
	}
	checkScript(t, first, "if ip link show dexwg0", "if nft list table ip dex_next", "create table ip dex_next",
		"wg set dexwg0 listen-port 51820 private-key /etc/wireguard/dex.key",
		"endpoint0=192.0.2.20:51820", "nft -c -f -", "trap 'undo' EXIT")
	if strings.Index(first, "ip link set dexwg0 up") > strings.Index(first, "ip -4 route add 10.77.0.2/32") {
		t.Error("peer route installed before bringing the WireGuard link up")
	}
	reconcile, err := renderPlan(config, true)
	if err != nil {
		t.Fatal(err)
	}
	batch := "table ip dex_next {}\ndelete table ip dex_next\nadd table ip dex_next\nadd chain ip dex_next forward"
	checkScript(t, reconcile, "nft -c -f - <<'NFT'\n"+batch, "nft -f - <<'NFT'\n"+batch,
		"if [ \"$wg_exists\" = 0 ]; then\nip link add dexwg0", "wg syncconf dexwg0 /dev/stdin",
		"ip route replace prohibit 198.51.100.0/24 table 12000",
		`if [ -z "$managed_rule" ]; then ip rule add priority 12001 from 192.0.2.0/24 lookup 12000; fi`,
		`ip -4 route del "$dest" table 12000`,
		`ip address del "$local" peer "$remote" dev dexwg0`)
	if strings.Contains(reconcile, "ip link set dexwg0 down") || strings.Contains(reconcile, "ip route flush") {
		t.Error("reconcile tears down a live tunnel or flushes the policy table")
	}

	down, err := renderDown(config)
	if err != nil {
		t.Fatal(err)
	}
	checkScript(t, down, "ip -4 rule show priority 12001 from 192.0.2.0/24 table 12000",
		`if [ -n "$managed_rule" ]; then ip -4 rule del priority 12001 from 192.0.2.0/24 lookup 12000; fi`,
		`if [ -n "$routes" ]; then ip -4 route flush table 12000; fi`,
		"FIB table does not exist", "nft list tables ip", "nft delete table ip dex_next",
		`if [ "$wg_exists" = 1 ]; then ip link del dev dexwg0; fi`)
	for _, forbidden := range []string{"test -r /etc", "ip_forward", "flush ruleset", "wg syncconf"} {
		if strings.Contains(down, forbidden) {
			t.Errorf("down unexpectedly uses %q", forbidden)
		}
	}
	config.Gateway.Table = 254
	if _, err := renderDown(config); err == nil {
		t.Error("down accepted a built-in route table")
	}
}

func TestLifecycleCLI(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, `node "$file" 100%.json`)
	data, err := json.Marshal(lifecycleConfig())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config, data, 0600); err != nil {
		t.Fatal(err)
	}
	var output strings.Builder
	if err := run([]string{"service", config}, &output); err != nil {
		t.Fatal(err)
	}
	unit := output.String()
	quotedName := `node \"$$file\" 100%%.json"`
	for _, line := range []string{"ExecStart=/usr/local/bin/dex-next reconcile ", "ExecReload=/usr/local/bin/dex-next reconcile ", "ExecStop=/usr/local/bin/dex-next down "} {
		if !strings.Contains(unit, line+`"`+dir+"/"+quotedName) {
			t.Errorf("missing quoted unit command %q", line)
		}
	}
	if _, err := renderService("/etc/dex/node\nExecStart=bad"); err == nil {
		t.Error("service accepted a path with a newline")
	}

	output.Reset()
	if err := run([]string{"plan-reconcile", config}, &output); err != nil {
		t.Fatal(err)
	}
	checkScript(t, output.String(), "wg syncconf", "delete table ip dex_next")

	if runtime.GOOS != "linux" {
		for _, command := range []string{"apply", "reconcile", "down", "check-tunnel", "status"} {
			t.Run(command, func(t *testing.T) {
				args := []string{command}
				if command != "status" {
					args = append(args, config)
				}
				if err := run(args, &output); err == nil || err.Error() != command+" requires Linux" {
					t.Fatalf("got %v, want a Linux requirement", err)
				}
			})
		}
	}

	bad := filepath.Join(dir, "invalid.json")
	if err := os.WriteFile(bad, []byte(`{"tunnel":{"mtu":1200,"unknown":true}}`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{"plan-reconcile", "reconcile", "down", "check-tunnel", "service"} {
		if err := run([]string{command, bad}, &output); err == nil || !strings.Contains(err.Error(), "unknown field") {
			t.Errorf("%s accepted an unknown JSON field: %v", command, err)
		}
	}
	for _, args := range [][]string{nil, {"status", config}, {"reconcile"}, {"invalid", config}} {
		if err := run(args, &output); err == nil || !strings.Contains(err.Error(), "usage:") {
			t.Errorf("accepted invalid arguments %v: %v", args, err)
		}
	}
}

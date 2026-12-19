// dex-next manages IPv4 routing, forwarding and tunnels for a Linux node.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
)

type Route struct {
	Prefix, Via, Device string
	Block               bool
}
type Gateway struct {
	Source          string
	Table, Priority int
	Routes          []Route
}
type Mapping struct {
	Source, Listen, Target, Protocol string
	Port, TargetPort                 uint16
}
type Config struct {
	Domains  *DomainPolicy
	Gateway  *Gateway
	Forwards []Mapping
	Tunnel   *Tunnel
}

func v4(s string) bool {
	a, e := netip.ParseAddr(s)
	return e == nil && a.Is4() && !a.IsUnspecified() && !a.IsMulticast()
}
func prefix(s string) bool {
	p, e := netip.ParsePrefix(s)
	return e == nil && p.Addr().Is4() && p == p.Masked()
}

var device = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$`)
var path = regexp.MustCompile(`^/[a-zA-Z0-9._/-]+$`)

func plan(c Config) (string, error) {
	return renderPlan(c, false)
}

func renderPlan(c Config, reconcile bool) (string, error) {
	var pre, steps, nft strings.Builder
	if c.Domains != nil {
		if _, err := engine(c, false); err != nil {
			return "", err
		}
		fmt.Fprintln(&pre, "command -v sing-box >/dev/null")
		fmt.Fprintf(&pre, "# DNS %s, default upstream %s\n", c.Domains.Listen, c.Domains.DefaultDNS)
		for _, r := range c.Domains.Rules {
			fmt.Fprintf(&pre, "# %s -> DNS %s, exit %s\n", r.Suffix, r.DNS, r.Exit)
		}
		g := *c.Gateway
		for _, r := range g.Routes {
			p, err := netip.ParsePrefix(r.Prefix)
			if err == nil && virtualPrefix.Contains(p.Addr()) && p.Bits() >= virtualPrefix.Bits() {
				return "", fmt.Errorf("gateway route overlaps reserved virtual range")
			}
		}
		g.Routes = append(append([]Route(nil), g.Routes...), Route{Prefix: fakeRange, Block: true})
		c.Gateway = &g
	}
	if c.Gateway == nil && c.Tunnel == nil && len(c.Forwards) == 0 {
		return "", fmt.Errorf("empty configuration")
	}
	if t := c.Tunnel; t != nil {
		if err := renderTunnel(&pre, &steps, *t, reconcile); err != nil {
			return "", err
		}
	} else if reconcile {
		pre.WriteString(wireGuardLink)
		steps.WriteString(deleteWireGuard)
	}
	cleanup := ""
	if g := c.Gateway; g != nil {
		if !prefix(g.Source) || g.Table < 1000 || g.Table > 32000 || g.Priority < 1000 || g.Priority > 32000 || len(g.Routes) == 0 {
			return "", fmt.Errorf("invalid gateway policy")
		}
		if reconcile {
			pre.WriteString(gatewayRuleCheck(g))
		} else {
			fmt.Fprintf(&pre, "if ip -4 rule show | grep -q '^%d:'; then exit 1; fi\nif ip -4 rule show | grep -Eq 'lookup %d( |$)'; then exit 1; fi\ntest -z \"$(ip -4 route show table %d 2>/dev/null)\"\n", g.Priority, g.Table, g.Table)
		}
		routeVerb := "add"
		if reconcile {
			routeVerb = "replace"
		}
		var destinations []string
		seen := map[string]bool{}
		for _, r := range g.Routes {
			if !prefix(r.Prefix) || seen[r.Prefix] {
				return "", fmt.Errorf("invalid or duplicate route prefix")
			}
			seen[r.Prefix] = true
			destinations = append(destinations, r.Prefix)
			switch {
			case strings.HasSuffix(r.Prefix, "/32"):
				destinations = append(destinations, strings.TrimSuffix(r.Prefix, "/32"))
			case r.Prefix == "0.0.0.0/0":
				destinations = append(destinations, "default")
			}
			if r.Block {
				if r.Device != "" || r.Via != "" {
					return "", fmt.Errorf("blocked route has next hop")
				}
				fmt.Fprintf(&steps, "ip route %s prohibit %s table %d\n", routeVerb, r.Prefix, g.Table)
			} else {
				if !v4(r.Via) || !device.MatchString(r.Device) {
					return "", fmt.Errorf("invalid route next hop")
				}
				fmt.Fprintf(&steps, "ip route %s %s via %s dev %s onlink table %d\n", routeVerb, r.Prefix, r.Via, r.Device, g.Table)
			}
			if !reconcile {
				fmt.Fprintln(&steps, "routesmade=1")
			}
		}
		addRule := fmt.Sprintf("ip rule add priority %d from %s lookup %d", g.Priority, g.Source, g.Table)
		if reconcile {
			fmt.Fprintf(&steps, `if [ -z "$managed_rule" ]; then %s; fi
routes=$(ip -4 route show table %d)
while read -r dest rest; do
  case "$dest" in
    prohibit) dest=${rest%%%% *};;
  esac
  case "$dest" in ''|%s) continue;; esac
  ip -4 route del "$dest" table %d
done <<ROUTES
$routes
ROUTES
`, addRule, g.Table, strings.Join(destinations, "|"), g.Table)
		} else {
			fmt.Fprintln(&steps, addRule+"\nrulemade=1")
			cleanup = fmt.Sprintf("if [ \"$rulemade\" = 1 ]; then ip rule del priority %d from %s lookup %d; fi\nif [ \"$routesmade\" = 1 ]; then ip route flush table %d; fi\n", g.Priority, g.Source, g.Table, g.Table)
		}
	}
	if len(c.Forwards) > 0 || c.Tunnel != nil {
		fmt.Fprintln(&pre, "command -v nft >/dev/null")
		if reconcile {
			fmt.Fprintln(&nft, "table ip dex_next {}\ndelete table ip dex_next\nadd table ip dex_next")
		} else {
			fmt.Fprintln(&pre, "if nft list table ip dex_next >/dev/null 2>&1; then exit 1; fi")
			fmt.Fprintln(&nft, "create table ip dex_next")
		}
		fmt.Fprintln(&nft, "add chain ip dex_next forward { type filter hook forward priority 0; policy accept; }")
		fmt.Fprintln(&nft, `add rule ip dex_next forward oifname "dexwg0" tcp flags & (syn|rst) == syn tcp option maxseg size set rt mtu`)
		if len(c.Forwards) > 0 {
			fmt.Fprintln(&nft, "add chain ip dex_next in_nat { type nat hook prerouting priority dstnat; policy accept; }\nadd chain ip dex_next out_nat { type nat hook postrouting priority srcnat; policy accept; }")
		}
		used := map[string]bool{}
		for _, m := range c.Forwards {
			if !v4(m.Listen) || !v4(m.Target) || !prefix(m.Source) || (m.Protocol != "tcp" && m.Protocol != "udp") || m.Port == 0 || m.TargetPort == 0 {
				return "", fmt.Errorf("invalid port mapping")
			}
			key := fmt.Sprintf("%s/%s/%d", m.Listen, m.Protocol, m.Port)
			if used[key] {
				return "", fmt.Errorf("duplicate listener %s", key)
			}
			used[key] = true
			fmt.Fprintf(&nft, "add rule ip dex_next in_nat ip saddr %s ip daddr %s %s dport %d dnat to %s:%d\n", m.Source, m.Listen, m.Protocol, m.Port, m.Target, m.TargetPort)
			fmt.Fprintf(&nft, "add rule ip dex_next out_nat ct status dnat ct original ip daddr %s ct original proto-dst %d ip saddr %s ip daddr %s %s dport %d masquerade\n", m.Listen, m.Port, m.Source, m.Target, m.Protocol, m.TargetPort)
		}
		fmt.Fprintf(&pre, "nft -c -f - <<'NFT'\n%sNFT\n", nft.String())
		fmt.Fprintf(&steps, "nft -f - <<'NFT'\n%sNFT\n", nft.String())
		if !reconcile {
			steps.WriteString("nftmade=1\n")
		}
	} else if reconcile {
		steps.WriteString("if command -v nft >/dev/null; then\n" + deleteNFT + "fi\n")
	}
	return "set -eu\ncommand -v ip >/dev/null\ntest \"$(cat /proc/sys/net/ipv4/ip_forward)\" = 1\n" + pre.String() + "wgmade=0; rulemade=0; routesmade=0; nftmade=0\nundo() {\nset +e\nif [ \"$nftmade\" = 1 ]; then nft delete table ip dex_next; fi\n" + cleanup + "if [ \"$wgmade\" = 1 ]; then ip link del dexwg0; fi\n}\ntrap 'undo' EXIT\ntrap 'exit 1' HUP INT TERM\n" + steps.String() + "trap - EXIT HUP INT TERM\n", nil
}

func run(args []string, output io.Writer) error {
	const usage = "usage: dex-next {plan|apply|serve|plan-reconcile|reconcile|down|check-tunnel|service} node.json; dex-next status"
	if len(args) == 1 && args[0] == "status" {
		if runtime.GOOS != "linux" {
			return fmt.Errorf("status requires Linux")
		}
		return status()
	}
	if len(args) != 2 {
		return fmt.Errorf("%s", usage)
	}
	switch args[0] {
	case "plan", "apply", "serve", "plan-reconcile", "reconcile", "down", "check-tunnel", "service":
	default:
		return fmt.Errorf("%s", usage)
	}
	f, e := os.Open(args[1])
	if e != nil {
		return e
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	var c Config
	if e := dec.Decode(&c); e != nil {
		return e
	}
	if e := dec.Decode(new(any)); e != io.EOF {
		return fmt.Errorf("unexpected trailing data")
	}
	var s string
	switch args[0] {
	case "plan-reconcile", "reconcile":
		s, e = renderPlan(c, true)
	case "down":
		s, e = renderDown(c)
	default:
		s, e = plan(c)
	}
	if e != nil {
		return e
	}
	switch args[0] {
	case "serve":
		return serveDomains(c)
	case "service":
		s, e = renderService(args[1])
		if e != nil {
			return e
		}
	case "apply", "reconcile", "down", "check-tunnel":
		if runtime.GOOS != "linux" {
			return fmt.Errorf("%s requires Linux", args[0])
		}
		if args[0] == "check-tunnel" {
			return checkTunnel(c.Tunnel)
		}
		cmd := exec.Command("/bin/sh", "-s")
		cmd.Stdin = strings.NewReader(s)
		cmd.Stdout = output
		cmd.Stderr = os.Stderr
		return cmd.Run()
	}
	_, e = io.WriteString(output, s)
	return e
}
func main() {
	if e := run(os.Args[1:], os.Stdout); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}

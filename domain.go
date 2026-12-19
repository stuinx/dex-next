package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Synthetic addresses retain domain identity when two names resolve to the same IPv4.
const fakeRange = "198.19.128.0/17"

var virtualPrefix = netip.MustParsePrefix(fakeRange)

type DomainPolicy struct {
	Listen, DefaultDNS string
	Nodes              map[string]ProxyNode
	Rules              []DomainRule
}
type ProxyNode struct{ Type, Endpoint, UUIDEnv, ServerName, WSPath, CAFile string }
type DomainRule struct{ Suffix, DNS, Exit string }
type obj = map[string]any

var dnsLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
var nodeID = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
var uuidText = regexp.MustCompile(`^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)

func hostname(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	if _, e := netip.ParseAddr(s); e == nil {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if !dnsLabel.MatchString(l) {
			return false
		}
	}
	return true
}
func endpoint(s string) (netip.AddrPort, error) {
	p, e := netip.ParseAddrPort(s)
	if e != nil || !v4(p.Addr().String()) || p.Port() == 0 || virtualPrefix.Contains(p.Addr()) {
		return p, fmt.Errorf("expected an IPv4 endpoint outside the virtual address pool")
	}
	return p, nil
}
func engine(c Config, secrets bool) (obj, error) {
	g, d := c.Gateway, c.Domains
	if g == nil || d == nil || !prefix(g.Source) || g.Priority < 1000 || len(d.Rules) == 0 {
		return nil, fmt.Errorf("domains require a gateway and domain rules")
	}
	listen, e := endpoint(d.Listen)
	if e != nil {
		return nil, fmt.Errorf("DNS listen: %w", e)
	}
	var outbound = []obj{{"type": "direct", "tag": "direct"}}
	for name, n := range d.Nodes {
		ep, e := endpoint(n.Endpoint)
		if e != nil || !nodeID.MatchString(name) || (name == "direct" || name == "gateway") {
			return nil, fmt.Errorf("invalid proxy node %q", name)
		}
		o := obj{"type": n.Type, "tag": name, "server": ep.Addr().String(), "server_port": ep.Port()}
		switch n.Type {
		case "socks":
			if n.UUIDEnv != "" || n.WSPath != "" || n.ServerName != "" || n.CAFile != "" {
				return nil, fmt.Errorf("unexpected TLS fields on SOCKS node %s", name)
			}
			o["version"] = "5"
		case "vless":
			if !envName.MatchString(n.UUIDEnv) || !hostname(n.ServerName) {
				return nil, fmt.Errorf("invalid VLESS identity configuration on %s", name)
			}
			if secrets {
				v := os.Getenv(n.UUIDEnv)
				if !uuidText.MatchString(v) {
					return nil, fmt.Errorf("invalid or missing UUID in %s", n.UUIDEnv)
				}
				o["uuid"] = v
			}
			tls := obj{"enabled": true, "server_name": n.ServerName}
			if n.CAFile != "" {
				tls["certificate_path"] = n.CAFile
			}
			o["tls"] = tls
			if n.WSPath != "" {
				if !strings.HasPrefix(n.WSPath, "/") {
					return nil, fmt.Errorf("invalid WS path")
				}
				o["transport"] = obj{"type": "ws", "path": n.WSPath}
			}
		default:
			return nil, fmt.Errorf("unsupported node type %q", n.Type)
		}
		outbound = append(outbound, o)
	}
	var servers = []obj{{"type": "fakeip", "tag": "virtual", "inet4_range": fakeRange}}
	dnsServers := map[string]string{}
	resolver := func(addr string) (string, error) {
		if t, ok := dnsServers[addr]; ok {
			return t, nil
		}
		ep, e := endpoint(addr)
		if e != nil || ep == listen {
			return "", fmt.Errorf("invalid or recursive DNS upstream")
		}
		t := fmt.Sprintf("dns-%d", len(dnsServers))
		dnsServers[addr] = t
		servers = append(servers, obj{"type": "udp", "tag": t, "server": ep.Addr().String(), "server_port": ep.Port()})
		return t, nil
	}
	def, e := resolver(d.DefaultDNS)
	if e != nil {
		return nil, e
	}
	seen := map[string]bool{}
	var dnsRules []obj
	routes := []obj{{"inbound": "dns-in", "source_ip_cidr": g.Source, "action": "hijack-dns"}, {"inbound": "dns-in", "action": "reject"}}
	rules := slices.Clone(d.Rules)
	sort.SliceStable(rules, func(i, j int) bool { return len(rules[i].Suffix) > len(rules[j].Suffix) })
	for _, r := range rules {
		if !hostname(r.Suffix) || seen[r.Suffix] {
			return nil, fmt.Errorf("invalid or duplicate suffix %q", r.Suffix)
		}
		seen[r.Suffix] = true
		server, e := resolver(r.DNS)
		if e != nil {
			return nil, e
		}
		if r.Exit == "gateway" {
			dnsRules = append(dnsRules, obj{"domain_suffix": r.Suffix, "action": "route", "server": server})
			continue
		}
		if _, ok := d.Nodes[r.Exit]; !ok && r.Exit != "direct" {
			return nil, fmt.Errorf("unknown node %q", r.Exit)
		}
		dnsRules = append(dnsRules, obj{"domain_suffix": r.Suffix, "query_type": "A", "action": "route", "server": "virtual"}, obj{"domain_suffix": r.Suffix, "query_type": []string{"AAAA", "HTTPS", "SVCB"}, "action": "predefined", "rcode": "NOERROR"}, obj{"domain_suffix": r.Suffix, "action": "route", "server": server})
		routes = append(routes, obj{"inbound": "domains-in", "source_ip_cidr": g.Source, "domain_suffix": r.Suffix, "action": "resolve", "server": server, "strategy": "ipv4_only"}, obj{"inbound": "domains-in", "source_ip_cidr": g.Source, "domain_suffix": r.Suffix, "action": "route", "outbound": r.Exit})
	}
	routes = append(routes, obj{"action": "reject"})
	return obj{"log": obj{"level": "warn"}, "experimental": obj{"cache_file": obj{"enabled": true, "path": "/var/lib/dex-next/fakeip.db", "store_fakeip": true}}, "dns": obj{"servers": servers, "rules": dnsRules, "final": def, "independent_cache": true}, "inbounds": []obj{
		{"type": "direct", "tag": "dns-in", "listen": listen.Addr().String(), "listen_port": listen.Port()},
		{"type": "tun", "tag": "domains-in", "interface_name": "dexdns0", "address": []string{"172.31.255.1/30"}, "auto_route": true, "route_address": []string{fakeRange}, "iproute2_table_index": g.Table + 33000, "iproute2_rule_index": g.Priority - 20, "stack": "system"}},
		"outbounds": outbound, "route": obj{"rules": routes, "default_domain_resolver": def}}, nil
}

func serveDomains(c Config) error {
	config, e := engine(c, true)
	if e != nil {
		return e
	}
	if runtime.GOOS != "linux" {
		return fmt.Errorf("domain routing requires Linux")
	}
	guard, e := exec.Command("ip", "-4", "route", "show", "table", strconv.Itoa(c.Gateway.Table), "exact", fakeRange).Output()
	if e != nil || !strings.HasPrefix(string(guard), "prohibit "+fakeRange) {
		return fmt.Errorf("apply the gateway plan before starting domain routing")
	}
	if e = os.MkdirAll("/var/lib/dex-next", 0700); e != nil {
		return e
	}
	b, e := json.Marshal(config)
	if e != nil {
		return e
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	cmd := exec.CommandContext(ctx, "sing-box", "run", "-c", "stdin")
	cmd.Stdin = bytes.NewReader(b)
	cmd.Stderr = os.Stderr
	cmd.Stdout = os.Stdout
	cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
	cmd.WaitDelay = 5 * time.Second
	return cmd.Run()
}

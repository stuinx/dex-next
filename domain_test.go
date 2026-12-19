package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func domainExample() Config {
	return Config{Gateway: &Gateway{Source: "192.0.2.0/24", Table: 12000, Priority: 12000}, Domains: &DomainPolicy{Listen: "192.0.2.1:53", DefaultDNS: "192.0.2.53:53", Nodes: map[string]ProxyNode{"edge": {Type: "vless", Endpoint: "192.0.2.2:443", ServerName: "edge.example", UUIDEnv: "DEX_TEST_NODE_UUID"}}, Rules: []DomainRule{{"example", "192.0.2.53:53", "edge"}, {"sub.example", "192.0.2.54:53", "gateway"}}}}
}
func TestDomainPolicy(t *testing.T) {
	c := domainExample()
	s, e := plan(c)
	if e != nil || !strings.Contains(s, "ip route add prohibit "+fakeRange) || len(c.Gateway.Routes) != 0 {
		t.Fatalf("missing independent virtual-range guard: %v", e)
	}
	conf, e := engine(c, false)
	if e != nil {
		t.Fatal(e)
	}
	if first := conf["dns"].(obj)["rules"].([]obj)[0]["domain_suffix"]; first != "sub.example" {
		t.Fatal("specific suffix must win")
	}
	t.Setenv("DEX_TEST_NODE_UUID", "")
	if _, e := engine(c, true); e == nil {
		t.Fatal("missing credential accepted")
	}
	b, _ := json.Marshal(conf)
	if strings.Contains(string(b), `"uuid":`) {
		t.Fatal("preview contains identity")
	}
}
func TestDomainRejectsBadInputs(t *testing.T) {
	for _, edit := range []func(*Config){
		func(c *Config) { c.Domains.Rules[0].Exit = "typo" },
		func(c *Config) { c.Domains.DefaultDNS = c.Domains.Listen },
		func(c *Config) { c.Domains.Rules[0].Suffix = "invalid..suffix" },
		func(c *Config) {
			c.Gateway.Routes = []Route{{Prefix: "198.19.129.0/24", Via: "10.0.0.1", Device: "eth0"}}
		},
	} {
		c := domainExample()
		edit(&c)
		if _, e := plan(c); e == nil {
			t.Fatal("invalid domain policy accepted")
		}
	}
}

package main

import (
	"strings"
	"testing"
)

func TestPlanRejectsAmbiguousForwards(t *testing.T) {
	m := Mapping{Source: "10.0.0.0/8", Listen: "192.0.2.1", Target: "10.1.2.3", Port: 443, TargetPort: 8443, Protocol: "tcp"}
	if _, err := plan(Config{Forwards: []Mapping{m, m}}); err == nil {
		t.Fatal("accepted duplicate listener")
	}
	m.Protocol = "tcp;true"
	if _, err := plan(Config{Forwards: []Mapping{m}}); err == nil {
		t.Fatal("accepted invalid protocol")
	}
}

func TestPlanRejectsInvalidRoute(t *testing.T) {
	g := Gateway{Source: "192.0.2.0/24", Table: 12000, Priority: 1000, Routes: []Route{{Prefix: "198.51.100.0/24", Via: "10.0.0.1", Device: "eth0;true"}}}
	if _, err := plan(Config{Gateway: &g}); err == nil {
		t.Fatal("accepted invalid interface")
	}
}

func TestScopedForward(t *testing.T) {
	m := Mapping{Source: "10.0.0.2/32", Listen: "192.0.2.7", Port: 443, Target: "10.1.2.3", TargetPort: 8443, Protocol: "udp"}
	s, e := plan(Config{Forwards: []Mapping{m}})
	if e != nil {
		t.Fatal(e)
	}
	for _, want := range []string{"ip saddr 10.0.0.2/32 ip daddr 192.0.2.7 udp dport 443 dnat to 10.1.2.3:8443", "ct original ip daddr 192.0.2.7 ct original proto-dst 443", "nft -c -f"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q", want)
		}
	}
}

package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"
)

func lookup(proto, server, name, want string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	r := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		if proto == "tcp" {
			network = "tcp4"
		}
		return (&net.Dialer{}).DialContext(ctx, network, server)
	}}
	ips, e := r.LookupNetIP(ctx, "ip4", name+".")
	if e != nil {
		return e
	}
	cidr, e := netip.ParsePrefix(want)
	if e != nil {
		return e
	}
	if len(ips) != 1 || !cidr.Contains(ips[0].Unmap()) {
		return fmt.Errorf("lookup %s got %v, want %s", name, ips, want)
	}
	fmt.Println(ips[0].Unmap())
	return nil
}

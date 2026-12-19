// A small endpoint that identifies which network path handled a probe.
package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"time"
)

func serve(addr, label string) error {
	u, e := net.ListenPacket("udp4", addr)
	if e != nil {
		return e
	}
	defer u.Close()
	l, e := net.Listen("tcp4", addr)
	if e != nil {
		return e
	}
	defer l.Close()
	go func() {
		var b [32]byte
		for {
			_, a, e := u.ReadFrom(b[:])
			if e != nil {
				return
			}
			u.WriteTo([]byte(label), a)
		}
	}()
	for {
		c, e := l.Accept()
		if e != nil {
			return e
		}
		c.Write([]byte(label))
		c.Close()
	}
}
func check(proto, addr, label string) error {
	c, e := net.DialTimeout(proto, addr, 2*time.Second)
	if e != nil {
		return e
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	if proto == "udp4" {
		if _, e = c.Write([]byte("?")); e != nil {
			return e
		}
	}
	var b [64]byte
	var n int
	if proto == "tcp4" {
		n, e = io.ReadFull(c, b[:len(label)])
	} else {
		n, e = c.Read(b[:])
	}
	if e != nil {
		return e
	}
	if string(b[:n]) != label {
		return fmt.Errorf("received %q, wanted %q", b[:n], label)
	}
	return nil
}

// A transparent TCP listener may accept before the remote handshake fails.
func noPayload(addr string) error {
	c, e := net.DialTimeout("tcp4", addr, 2*time.Second)
	if e != nil {
		return nil
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	var b [1]byte
	n, e := c.Read(b[:])
	if n > 0 || e == nil {
		return fmt.Errorf("unexpected application data from %s", addr)
	}
	return nil
}
func main() {
	a := os.Args
	var e error
	if len(a) == 3 && a[1] == "no-payload" {
		e = noPayload(a[2])
	} else if len(a) == 3 && a[1] == "cert" {
		e = issueCert(a[2])
	} else if len(a) == 6 && a[1] == "lookup" {
		e = lookup(a[2], a[3], a[4], a[5])
	} else if len(a) == 4 && a[1] == "serve" {
		e = serve(a[2], a[3])
	} else if len(a) == 5 && a[1] == "check" {
		e = check(a[2], a[3], a[4])
	} else {
		e = fmt.Errorf("bad probe arguments")
	}
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}

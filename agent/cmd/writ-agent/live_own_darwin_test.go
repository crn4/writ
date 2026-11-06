//go:build live

package main

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

func dnsQuery(name string, id uint16) []byte {
	q := binary.BigEndian.AppendUint16(nil, id)
	q = append(q, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0)
	for _, l := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		q = append(q, byte(len(l)))
		q = append(q, l...)
	}
	return append(q, 0, 0, 28, 0, 1)
}

func TestLiveOwnAddress(t *testing.T) {
	own, name := os.Getenv("LIVE_OWN"), os.Getenv("LIVE_NAME")
	if own == "" || name == "" {
		t.Skip("needs a running agent: LIVE_OWN=<the node's writ address> LIVE_NAME=<a name in its network>")
	}
	addr := netip.MustParseAddr(own)
	for _, network := range []string{"tcp6", "udp6"} {
		t.Run(network, func(t *testing.T) {
			c, err := net.DialTimeout(network, netip.AddrPortFrom(addr, 53).String(), 3*time.Second)
			if err != nil {
				t.Fatalf("dial the node's own address: %v", err)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(3 * time.Second))
			q := dnsQuery(name, 0x5717)
			if network == "tcp6" {
				q = append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)
			}
			if _, err := c.Write(q); err != nil {
				t.Fatal(err)
			}
			b := make([]byte, 1500)
			var n int
			if network == "tcp6" {
				var l [2]byte
				if _, err = io.ReadFull(c, l[:]); err == nil {
					n, err = io.ReadFull(c, b[:min(int(binary.BigEndian.Uint16(l[:])), len(b))])
				}
			} else {
				n, err = c.Read(b)
			}
			if err != nil || n < 12 || binary.BigEndian.Uint16(b) != 0x5717 || binary.BigEndian.Uint16(b[6:]) == 0 {
				t.Fatalf("no answer for %s from the node's own address: %d bytes %v", name, n, err)
			}
		})
	}
	t.Run("system resolver", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		got, err := net.DefaultResolver.LookupNetIP(ctx, "ip6", name)
		if err != nil || !slices.ContainsFunc(got, func(a netip.Addr) bool { return a.Is6() && a.As16()[0] == 0xfd }) {
			t.Fatalf("%s through /etc/resolver: %v %v", name, got, err)
		}
	})
}

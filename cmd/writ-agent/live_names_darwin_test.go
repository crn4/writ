//go:build live

package main

import (
	"cmp"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"os"
	osexec "os/exec"
	"slices"
	"strconv"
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

func inNetwork(a netip.Addr) bool { return a.Is6() && a.As16()[0] == 0xfd }

func TestLiveNames(t *testing.T) {
	name := os.Getenv("LIVE_NAME")
	if name == "" {
		t.Skip("needs a running agent: LIVE_NAME=<a name in its network> [LIVE_DNS=<dns.loopback>]")
	}
	served := netip.MustParseAddrPort(cmp.Or(os.Getenv("LIVE_DNS"), "127.0.0.1:54"))
	labels := strings.Split(strings.TrimSuffix(name, "."), ".")
	t.Run("resolver file", func(t *testing.T) {
		b, err := os.ReadFile("/etc/resolver/" + labels[len(labels)-2] + ".internal")
		want := "nameserver " + served.Addr().String() + "\n"
		if served.Port() != 53 {
			want += "port " + strconv.Itoa(int(served.Port())) + "\n"
		}
		if err != nil || string(b) != want {
			t.Fatalf("%q %v, want %q", b, err, want)
		}
	})
	for _, proto := range []string{"tcp", "udp"} {
		t.Run(proto, func(t *testing.T) {
			c, err := net.DialTimeout(proto, served.String(), 3*time.Second)
			if err != nil {
				t.Fatalf("dial the agent's DNS: %v", err)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(3 * time.Second))
			q := dnsQuery(name, 0x5717)
			if proto == "tcp" {
				q = append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)
			}
			if _, err := c.Write(q); err != nil {
				t.Fatal(err)
			}
			b := make([]byte, 1500)
			var n int
			if proto == "tcp" {
				var l [2]byte
				if _, err = io.ReadFull(c, l[:]); err == nil {
					n, err = io.ReadFull(c, b[:min(int(binary.BigEndian.Uint16(l[:])), len(b))])
				}
			} else {
				n, err = c.Read(b)
			}
			if err != nil || n < 12 || binary.BigEndian.Uint16(b) != 0x5717 || binary.BigEndian.Uint16(b[6:]) == 0 {
				t.Fatalf("no answer for %s from %v: %d bytes %v", name, served, n, err)
			}
		})
	}
	t.Run("dscacheutil", func(t *testing.T) {
		out, err := osexec.Command("/usr/bin/dscacheutil", "-q", "host", "-a", "name", name).Output()
		var got []netip.Addr
		for _, l := range strings.Split(string(out), "\n") {
			if v, ok := strings.CutPrefix(l, "ipv6_address: "); ok {
				if a, err := netip.ParseAddr(strings.TrimSpace(v)); err == nil {
					got = append(got, a)
				}
			}
		}
		if err != nil || !slices.ContainsFunc(got, inNetwork) {
			t.Fatalf("%s: %q %v", name, out, err)
		}
	})
	t.Run("getaddrinfo", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		got, err := net.DefaultResolver.LookupNetIP(ctx, "ip6", name)
		if err != nil || !slices.ContainsFunc(got, inNetwork) {
			t.Fatalf("%s: %v %v", name, got, err)
		}
	})
}

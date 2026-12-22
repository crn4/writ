package main

import (
	"net"
	"net/netip"
	"os"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/conn"
)

func boundUDP(t *testing.T, port uint16) (sockets, gro int) {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		fd, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		if kind, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE); err != nil || kind != unix.SOCK_DGRAM {
			continue
		}
		sa, err := unix.Getsockname(fd)
		if err != nil {
			continue
		}
		switch a := sa.(type) {
		case *unix.SockaddrInet4:
			if a.Port != int(port) {
				continue
			}
		case *unix.SockaddrInet6:
			if a.Port != int(port) {
				continue
			}
		default:
			continue
		}
		sockets++
		if v, err := unix.GetsockoptInt(fd, unix.IPPROTO_UDP, unix.UDP_GRO); err == nil && v == 1 {
			gro++
		}
	}
	return sockets, gro
}

func TestBindDeliversAfterAnEmptyDatagram(t *testing.T) {
	packet := []byte{1, 0, 0, 0, 9}
	for _, c := range []struct {
		name  string
		order [][]byte
	}{
		{"empty then packet", [][]byte{{}, packet}},
		{"packet then empty", [][]byte{packet, {}}},
		{"two empty then packet", [][]byte{{}, {}, packet}},
		{"packet only", [][]byte{packet}},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := newBind(nil)
			fns, port, err := b.Open(0)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { b.Close() })
			if sockets, gro := boundUDP(t, port); sockets == 0 || gro != sockets {
				t.Fatalf("UDP_GRO is on for %d of the bind's %d sockets on port %d; the test needs it on every one (Linux 5.12 or later)", gro, sockets, port)
			}
			s, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			to := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
			for _, m := range c.order {
				if n, err := s.WriteToUDPAddrPort(m, to); err != nil || n != len(m) {
					t.Fatalf("sent %d of %d bytes: %v", n, len(m), err)
				}
			}
			got := make(chan []byte, 8)
			for _, f := range fns {
				go func() {
					n := b.BatchSize()
					bufs, sizes, eps := make([][]byte, n), make([]int, n), make([]conn.Endpoint, n)
					for i := range bufs {
						bufs[i] = make([]byte, 2048)
					}
					for {
						k, err := f(bufs, sizes, eps)
						if err != nil {
							return
						}
						for i := range k {
							if sizes[i] > 0 {
								got <- append([]byte(nil), bufs[i][:sizes[i]]...)
							}
						}
					}
				}()
			}
			select {
			case m := <-got:
				if string(m) != string(packet) {
					t.Fatalf("delivered %x, want %x", m, packet)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("the packet was not delivered in 2 s")
			}
		})
	}
}

package netcfg

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

var (
	v6 = netip.MustParsePrefix("fd12:3456:789a:1:2:3:4:5/48")
	v4 = netip.MustParsePrefix("100.64.0.9/10")
)

func TestMask(t *testing.T) {
	for _, c := range []struct {
		bits, size int
		want       []byte
	}{{48, 16, append(bytes.Repeat([]byte{0xff}, 6), make([]byte, 10)...)}, {10, 4, []byte{0xff, 0xc0, 0, 0}}, {0, 4, []byte{0, 0, 0, 0}}, {32, 4, []byte{0xff, 0xff, 0xff, 0xff}}} {
		if got := mask(c.bits, c.size); !bytes.Equal(got, c.want) {
			t.Fatalf("/%d: %x", c.bits, got)
		}
	}
}

func TestLinuxIn6Ifreq(t *testing.T) {
	b, err := linuxIn6Ifreq(v6, 7)
	if err != nil {
		t.Fatal(err)
	}
	a := v6.Addr().As16()
	if !bytes.Equal(b[:16], a[:]) || binary.NativeEndian.Uint32(b[16:]) != 48 || binary.NativeEndian.Uint32(b[20:]) != 7 {
		t.Fatalf("%x", b)
	}
	if _, err := linuxIn6Ifreq(v4, 7); err == nil {
		t.Fatal("an IPv4 prefix in an in6_ifreq")
	}
}

func TestDarwinIn6AliasReq(t *testing.T) {
	b, err := darwinIn6AliasReq("utun4", v6)
	if err != nil {
		t.Fatal(err)
	}
	a := v6.Addr().As16()
	switch {
	case string(b[:5]) != "utun4" || b[5] != 0:
		t.Fatal("name")
	case b[16] != 28 || b[17] != 30 || !bytes.Equal(b[24:40], a[:]):
		t.Fatalf("address %x", b[16:44])
	case !bytes.Equal(b[44:72], make([]byte, 28)):
		t.Fatal("destination set")
	case b[72] != 28 || b[73] != 30 || !bytes.Equal(b[80:96], mask(48, 16)):
		t.Fatalf("prefix mask %x", b[72:100])
	case binary.NativeEndian.Uint32(b[120:]) != in6Infinite || binary.NativeEndian.Uint32(b[124:]) != in6Infinite, binary.NativeEndian.Uint32(b[100:]) != in6IffNodad:
		t.Fatal("lifetimes")
	}
	if _, err := darwinIn6AliasReq("a-name-too-long-0", v6); err == nil {
		t.Fatal("a long interface name")
	}
}

func TestDarwinIfAliasReq(t *testing.T) {
	b, err := darwinIfAliasReq("utun4", v4)
	if err != nil {
		t.Fatal(err)
	}
	for _, off := range []int{16, 32} {
		if b[off] != 16 || b[off+1] != 2 || !bytes.Equal(b[off+4:off+8], []byte{100, 64, 0, 9}) {
			t.Fatalf("address at %d: %x", off, b[off:off+16])
		}
	}
	if !bytes.Equal(b[52:56], []byte{0xff, 0xc0, 0, 0}) {
		t.Fatalf("mask %x", b[48:64])
	}
	if _, err := darwinIfAliasReq("utun4", v6); err == nil {
		t.Fatal("an IPv6 prefix in an ifaliasreq")
	}
}

func TestDarwinRouteAdd(t *testing.T) {
	for _, c := range []struct {
		p    netip.Prefix
		size int
	}{{v6, 28}, {v4, 16}} {
		b, err := darwinRouteAdd(3, 11, c.p)
		if err != nil {
			t.Fatal(err)
		}
		gw := rtMsghdrSize + c.size
		switch {
		case len(b) != rtMsghdrSize+2*c.size+20 || int(binary.NativeEndian.Uint16(b)) != len(b):
			t.Fatal("length")
		case b[2] != rtmVersion || b[3] != rtmAdd || binary.NativeEndian.Uint16(b[4:]) != 11:
			t.Fatal("header")
		case binary.NativeEndian.Uint32(b[8:]) != rtfUp|rtfStatic || binary.NativeEndian.Uint32(b[12:]) != 7 || binary.NativeEndian.Uint32(b[20:]) != 3:
			t.Fatal("flags, addresses or sequence")
		case int(b[rtMsghdrSize]) != c.size:
			t.Fatal("destination")
		case b[gw] != 20 || b[gw+1] != darwinAFLink || binary.NativeEndian.Uint16(b[gw+2:]) != 11:
			t.Fatalf("gateway %x", b[gw:gw+20])
		case int(b[gw+20]) != c.size:
			t.Fatal("netmask")
		}
		masked := c.p.Masked().Addr().AsSlice()
		off := 8
		if c.size == 16 {
			off = 4
		}
		if !bytes.Equal(b[rtMsghdrSize+off:rtMsghdrSize+off+len(masked)], masked) {
			t.Fatal("the destination is not the masked prefix")
		}
	}
}

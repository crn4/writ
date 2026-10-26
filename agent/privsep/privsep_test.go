//go:build unix

package privsep

import (
	"errors"
	"flag"
	"io"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/crn4/writ/params"
	"golang.org/x/sys/unix"
)

var network = params.ULA{0xfd, 1, 2, 3, 4, 5}

type recorder struct {
	added []netip.Prefix
	fail  error
}

func (r *recorder) add(ifname string, p netip.Prefix) error {
	if ifname != "writ0" {
		return errors.New("another interface")
	}
	if r.fail != nil {
		return r.fail
	}
	r.added = append(r.added, p)
	return nil
}

func req(a netip.Addr) []byte { return append([]byte{cmdAddress}, a.AsSlice()...) }

func TestParent(t *testing.T) {
	r := &recorder{}
	p := NewParent("writ0", network, r.add)
	own6 := netip.MustParseAddr("fd01:203:405:aaaa::1")
	own4 := netip.MustParseAddr("100.64.3.4")
	for _, c := range []struct {
		name string
		req  []byte
		want error
	}{
		{"garbage", []byte{9, 1, 2}, ErrRequest},
		{"empty", nil, ErrRequest},
		{"short address", []byte{cmdAddress, 1, 2, 3}, ErrRequest},
		{"v4-mapped", req(netip.MustParseAddr("::ffff:100.64.3.4")), ErrRequest},
		{"outside the network", req(netip.MustParseAddr("fd01:203:406::1")), ErrRange},
		{"a global address", req(netip.MustParseAddr("2001:db8::1")), ErrRange},
		{"outside 100.64/10", req(netip.MustParseAddr("100.128.0.1")), ErrRange},
		{"own IPv6", req(own6), nil},
		{"own IPv6 again", req(own6), nil},
		{"another IPv6", req(netip.MustParseAddr("fd01:203:405:aaaa::2")), ErrChanged},
		{"own IPv4", req(own4), nil},
		{"another IPv4", req(netip.MustParseAddr("100.64.3.5")), ErrChanged},
	} {
		if err := p.handle(c.req); !errors.Is(err, c.want) {
			t.Fatalf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
	if len(r.added) != 2 || r.added[0] != netip.PrefixFrom(own6, 48) || r.added[1] != netip.PrefixFrom(own4, 10) {
		t.Fatalf("added %v", r.added)
	}
	failing := &recorder{fail: errors.New("no")}
	broken := NewParent("writ0", network, failing.add)
	if err := broken.handle(req(own6)); err == nil {
		t.Fatal("a failed address was accepted")
	}
	if err := broken.handle(req(netip.MustParseAddr("fd01:203:405:aaaa::9"))); !errors.Is(err, ErrChanged) {
		t.Fatalf("a second address after a failed add: %v", err)
	}
	failing.fail = nil
	if err := broken.handle(req(own6)); err != nil || len(failing.added) != 1 {
		t.Fatalf("retrying the same address: %v %v", err, failing.added)
	}
}

func TestServeAndClient(t *testing.T) {
	parent, child, err := Pair()
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	r := &recorder{}
	done := make(chan error, 1)
	go func() { done <- NewParent("writ0", network, r.add).Serve(parent) }()
	c, err := NewClient(child, time.Second)
	child.Close()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Address(netip.MustParseAddr("fd01:203:405::7")); err != nil {
		t.Fatal(err)
	}
	if err := c.Address(netip.MustParseAddr("10.0.0.1")); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "outside") {
		t.Fatalf("got %v", err)
	}
	if _, err := c.c.Write(nil); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	if n, err := c.c.Read(buf); err != nil || n < 1 || buf[0] != replyErr {
		t.Fatalf("an empty datagram: %v %v", buf[:n], err)
	}
	if err := c.Address(netip.MustParseAddr("fd01:203:405::7")); err != nil {
		t.Fatalf("the parent stopped after an empty datagram: %v", err)
	}
	c.Close()
	parent.Close()
	<-done
	if len(r.added) != 1 {
		t.Fatalf("added %v", r.added)
	}
}

func TestSpawnRefusesRoot(t *testing.T) {
	if _, err := Spawn("/bin/true", nil, 0, 0); !errors.Is(err, ErrRoot) {
		t.Fatalf("got %v", err)
	}
	if _, err := Spawn("/bin/true", nil, 0, 1000); !errors.Is(err, ErrRoot) {
		t.Fatalf("user 0: %v", err)
	}
	if _, err := Spawn("/bin/true", nil, 1000, 0); !errors.Is(err, ErrRoot) {
		t.Fatalf("group 0: %v", err)
	}
}

func FuzzParent(f *testing.F) {
	f.Add(req(netip.MustParseAddr("fd01:203:405::7")))
	f.Add(req(netip.MustParseAddr("100.64.0.1")))
	f.Fuzz(func(t *testing.T, b []byte) {
		r := &recorder{}
		p := NewParent("writ0", network, r.add)
		p.handle(b)
		p.handle(b)
		for _, a := range r.added {
			in6 := a.Addr().Is6() && a.Bits() == 48 && [6]byte(a.Addr().AsSlice()[:6]) == [6]byte(network)
			in4 := a.Addr().Is4() && a.Bits() == 10 && carrierGrade.Contains(a.Addr())
			if !in6 && !in4 {
				t.Fatalf("configured %v", a)
			}
		}
		if len(r.added) > 1 {
			t.Fatal("one request configured twice")
		}
	})
}

func TestStartSeals(t *testing.T) {
	fd, err := unix.Dup(2)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	cmd, err := start(os.Args[0], []string{"-test.run=^TestDescriptorsChild$", "descriptors-child"}, nil, []*os.File{w})
	w.Close()
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(r)
	if err := cmd.Wait(); err != nil || string(got) != "sealed" {
		t.Fatalf("the child saw inherited descriptors: %q %v", got, err)
	}
}

func TestDescriptorsChild(t *testing.T) {
	if !slices.Contains(flag.Args(), "descriptors-child") {
		t.Skip("runs as the child of TestStartSeals")
	}
	entries, err := os.ReadDir("/dev/fd")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		fd, err := strconv.Atoi(e.Name())
		if err != nil || fd <= 3 {
			continue
		}
		if fl, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err == nil && fl&unix.FD_CLOEXEC == 0 {
			t.Fatalf("descriptor %d was inherited", fd)
		}
	}
	if _, err := os.NewFile(3, "proof").WriteString("sealed"); err != nil {
		t.Fatal(err)
	}
}

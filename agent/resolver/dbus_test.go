package resolver

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

type call struct {
	member, signature string
	body              []byte
}

type fakeBus struct {
	t      *testing.T
	path   string
	mu     sync.Mutex
	linked bool
	dot    bool
	calls  []call
	refuse map[string]bool
	stall  bool
	uid    string
}

func returnMessage(serial, to uint32, typ byte, errName, signature string, body []byte) []byte {
	e := enc{}
	e.b = append(e.b, 'l', typ, 1, 1)
	e.u32(uint32(len(body)))
	e.u32(serial)
	e.array(8, func() {
		e.pad(8)
		e.byte(fieldReplySerial)
		e.sig("u")
		e.u32(to)
		if errName != "" {
			e.field(fieldErrorName, "s", errName)
		}
		if signature != "" {
			e.field(fieldSignature, "g", signature)
		}
	})
	e.pad(8)
	return append(e.b, body...)
}

func newFakeBus(t *testing.T) *fakeBus {
	dir, err := os.MkdirTemp("", "bus")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	f := &fakeBus{t: t, path: filepath.Join(dir, "s"), refuse: map[string]bool{}}
	l, err := net.Listen("unix", f.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	return f
}

func (f *fakeBus) serve(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	line, err := r.ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "\x00AUTH EXTERNAL ") {
		return
	}
	id, _ := hex.DecodeString(strings.TrimSpace(strings.TrimPrefix(line, "\x00AUTH EXTERNAL ")))
	f.mu.Lock()
	f.uid = string(id)
	f.mu.Unlock()
	c.Write([]byte("OK 0123456789abcdef\r\n"))
	if line, err = r.ReadString('\n'); err != nil || line != "BEGIN\r\n" {
		return
	}
	b := &bus{c: c, r: r}
	serial := uint32(100)
	for {
		m, err := b.read()
		if err != nil {
			return
		}
		serial++
		c.Write(returnMessage(serial, 0, 4, "", "", nil))
		f.mu.Lock()
		f.calls = append(f.calls, call{m.member, m.signature, m.body})
		refused, linked, stall, dot := f.refuse[m.member], f.linked, f.stall, f.dot
		switch {
		case refused:
		case m.member == "SetLinkDomains":
			f.linked = true
			f.dot = bytes.Contains(m.body, []byte{1, 0, 0, 0, '.', 0})
		case m.member == "RevertLink":
			f.linked = false
		}
		f.mu.Unlock()
		if stall {
			continue
		}
		var out enc
		switch {
		case refused:
			out.str("refused")
			c.Write(returnMessage(serial, m.serial, msgError, "org.freedesktop.DBus.Error.AccessDenied", "s", out.b))
		case m.member == "Hello":
			out.str(":1.99")
			c.Write(returnMessage(serial, m.serial, msgReturn, "", "s", out.b))
		case m.member == "GetLink":
			out.str("/org/freedesktop/resolve1/link/_39")
			c.Write(returnMessage(serial, m.serial, msgReturn, "", "o", out.b))
		case m.member == "Get":
			v := domainsVariant(linked, "home.internal")
			if dot {
				v = domainsVariant(linked, "home.internal", ".")
			}
			c.Write(returnMessage(serial, m.serial, msgReturn, "", "v", v))
		default:
			c.Write(returnMessage(serial, m.serial, msgReturn, "", "", nil))
		}
	}
}

func (f *fakeBus) take() []call {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := f.calls
	f.calls = nil
	return c
}

func domainsVariant(linked bool, domain string, routes ...string) []byte {
	var e enc
	e.sig("a(sb)")
	e.array(8, func() {
		e.pad(8)
		e.str("other.example")
		e.bool(false)
		e.pad(8)
		e.str(domain)
		e.bool(false)
		if linked {
			e.pad(8)
			e.str(domain)
			e.bool(true)
		}
		for _, r := range routes {
			e.pad(8)
			e.str(r)
			e.bool(true)
		}
	})
	return e.b
}

func members(cs []call) string {
	var s []string
	for _, c := range cs {
		s = append(s, c.member)
	}
	return strings.Join(s, " ")
}

func loopback(t *testing.T) *net.Interface {
	ifcs, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for i := range ifcs {
		if ifcs[i].Flags&net.FlagLoopback != 0 {
			return &ifcs[i]
		}
	}
	t.Skip("no loopback interface")
	return nil
}

const setLink = "SetLinkDNS SetLinkDomains SetLinkDefaultRoute SetLinkLLMNR SetLinkMulticastDNS SetLinkDNSSEC SetLinkDNSOverTLS"

func TestResolved(t *testing.T) {
	f := newFakeBus(t)
	lo := loopback(t)
	r, err := NewResolved(f.path, lo.Name, []byte("home"), 53, 0, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	v6, v4 := netip.MustParseAddr("fd01:203:405::7"), netip.MustParseAddr("100.64.0.7")
	f.refuse["SetLinkDefaultRoute"] = true
	if err := r.Integrate([]netip.Addr{v6, v4}); err != nil {
		t.Fatal(err)
	}
	calls := f.take()
	if got := members(calls); got != "Hello "+setLink {
		t.Fatalf("calls %s", got)
	}
	if f.uid != "0" {
		t.Fatalf("authenticated as %q", f.uid)
	}
	index := binary.LittleEndian.AppendUint32(nil, uint32(lo.Index))
	dns := append(bytes.Clone(index), 36, 0, 0, 0, 10, 0, 0, 0, 16, 0, 0, 0)
	dns = append(dns, v6.AsSlice()...)
	dns = append(dns, 2, 0, 0, 0, 4, 0, 0, 0)
	dns = append(dns, v4.AsSlice()...)
	if calls[1].signature != "ia(iay)" || !bytes.Equal(calls[1].body, dns) {
		t.Fatalf("SetLinkDNS %s %x\nwant %x", calls[1].signature, calls[1].body, dns)
	}
	domains := append(bytes.Clone(index), 24, 0, 0, 0, 13, 0, 0, 0)
	domains = append(domains, "home.internal\x00\x00\x00"...)
	domains = append(domains, 1, 0, 0, 0)
	if calls[2].signature != "ia(sb)" || !bytes.Equal(calls[2].body, domains) {
		t.Fatalf("SetLinkDomains %s %x\nwant %x", calls[2].signature, calls[2].body, domains)
	}
	if want := append(bytes.Clone(index), 0, 0, 0, 0); !bytes.Equal(calls[3].body, want) {
		t.Fatalf("SetLinkDefaultRoute %x", calls[3].body)
	}
	if want := append(bytes.Clone(index), 2, 0, 0, 0, 'n', 'o', 0); calls[4].signature != "is" || !bytes.Equal(calls[4].body, want) {
		t.Fatalf("SetLinkLLMNR %s %x", calls[4].signature, calls[4].body)
	}

	cs := f.take()
	if err := r.Refresh(); err != nil || members(cs) != "" {
		t.Fatalf("calls left: %s", members(cs))
	}
	if cs := f.take(); members(cs) != "GetLink Get" || !bytes.Equal(cs[0].body, index) || string(cs[1].body[4:33]) != "org.freedesktop.resolve1.Link" {
		t.Fatalf("a refresh with the link integrated: %s", members(cs))
	}
	f.mu.Lock()
	f.linked = false
	f.mu.Unlock()
	if err := r.Refresh(); err != nil || members(f.take()) != "GetLink Get "+setLink {
		t.Fatalf("a refresh after the link was reset: %v", err)
	}
	f.refuse["SetLinkDomains"] = true
	f.mu.Lock()
	f.linked = false
	f.mu.Unlock()
	var be *BusError
	if err := r.Refresh(); !errors.As(err, &be) || be.Name != "org.freedesktop.DBus.Error.AccessDenied" || be.Text != "refused" {
		t.Fatalf("a refused domain: %v", err)
	}
	f.take()
	delete(f.refuse, "SetLinkDomains")
	if err := r.Refresh(); err != nil || members(f.take()) != "GetLink Get "+setLink {
		t.Fatalf("an unfinished integration was not retried: %v", err)
	}
	f.refuse["RevertLink"] = true
	if err := r.Close(); err != nil || members(f.take()) != "RevertLink" {
		t.Fatalf("close: %v", err)
	}
	if err := r.Close(); err != nil || members(f.take()) != "" {
		t.Fatalf("a second close: %v", err)
	}
}

func TestResolvedBudget(t *testing.T) {
	f := newFakeBus(t)
	r, _ := NewResolved(f.path, loopback(t).Name, []byte("home"), 53, 0, 300*time.Millisecond)
	f.mu.Lock()
	f.stall = true
	f.mu.Unlock()
	start := time.Now()
	if err := r.Integrate([]netip.Addr{netip.MustParseAddr("100.64.0.7")}); err == nil {
		t.Fatal("integrated over a silent bus")
	}
	if took := time.Since(start); took > time.Second {
		t.Fatalf("one integration took %v over a budget of 300ms", took)
	}
}

func TestResolvedPort(t *testing.T) {
	f := newFakeBus(t)
	lo := loopback(t)
	r, _ := NewResolved(f.path, lo.Name, []byte("home"), 5353, 0, 5*time.Second)
	if err := r.Integrate([]netip.Addr{netip.MustParseAddr("100.64.0.7")}); err != nil {
		t.Fatal(err)
	}
	calls := f.take()
	want := binary.LittleEndian.AppendUint32(nil, uint32(lo.Index))
	want = append(want, 21, 0, 0, 0, 2, 0, 0, 0, 4, 0, 0, 0, 100, 64, 0, 7, 0xe9, 0x14, 0, 0, 0, 0, 0, 0, 0)
	if calls[1].member != "SetLinkDNSEx" || calls[1].signature != "ia(iayqs)" || !bytes.Equal(calls[1].body, want) {
		t.Fatalf("%s %s %x\nwant %x", calls[1].member, calls[1].signature, calls[1].body, want)
	}
}

func TestResolvedRefuses(t *testing.T) {
	if _, err := NewResolved("/x", "lo", []byte("Home"), 53, 0, time.Second); err == nil {
		t.Fatal("a label outside the alphabet")
	}
	r, _ := NewResolved(filepath.Join(t.TempDir(), "none"), "lo", []byte("home"), 53, 0, time.Second)
	if err := r.Integrate([]netip.Addr{netip.MustParseAddr("100.64.0.7")}); err == nil {
		t.Fatal("integrated without a bus")
	}
	if err := r.Refresh(); err == nil {
		t.Fatal("refreshed without a bus")
	}
	f := newFakeBus(t)
	r, _ = NewResolved(f.path, "writ-none-0", []byte("home"), 53, 0, time.Second)
	if err := r.Integrate([]netip.Addr{netip.MustParseAddr("100.64.0.7")}); err == nil {
		t.Fatal("integrated a missing interface")
	}
}

func TestHasDomain(t *testing.T) {
	for _, c := range []struct {
		name string
		in   []byte
		ok   bool
		err  bool
	}{
		{"linked", domainsVariant(true, "home.internal"), true, false},
		{"only a search domain of the same name", domainsVariant(false, "home.internal"), false, false},
		{"another type", append([]byte{1, 's', 0, 0}, 0, 0, 0, 0, 0), false, true},
		{"an array past the end", append([]byte{5, 'a', '(', 's', 'b', ')', 0, 0}, 0xff, 0, 0, 0), false, true},
		{"a cut string", domainsVariant(true, "home.internal")[:20], false, true},
	} {
		ok, err := hasDomain(c.in, "home.internal")
		if ok != c.ok || (err != nil) != c.err {
			t.Errorf("%s: %v %v", c.name, ok, err)
		}
	}
}

func FuzzRead(f *testing.F) {
	f.Add(returnMessage(1, 1, msgReturn, "", "s", []byte{1, 0, 0, 0, 'a', 0}))
	f.Add(returnMessage(1, 1, msgError, "x.y", "s", []byte{1, 0, 0, 0, 'a', 0}))
	f.Fuzz(func(t *testing.T, in []byte) {
		b := &bus{r: bufio.NewReader(bytes.NewReader(in))}
		for range 4 {
			if _, err := b.read(); err != nil {
				return
			}
		}
	})
}

func TestResolvedExit(t *testing.T) {
	f := newFakeBus(t)
	lo := loopback(t)
	r, err := NewResolved(f.path, lo.Name, []byte("home"), 53, 0, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.SetExit(true); err != nil || members(f.take()) != "" {
		t.Fatalf("exit before any address: %v", err)
	}
	if err := r.Integrate([]netip.Addr{netip.MustParseAddr("100.64.0.7")}); err != nil {
		t.Fatal(err)
	}
	calls := f.take()
	index := binary.LittleEndian.AppendUint32(nil, uint32(lo.Index))
	domains := append(bytes.Clone(index), 36, 0, 0, 0, 13, 0, 0, 0)
	domains = append(domains, "home.internal\x00\x00\x00"...)
	domains = append(domains, 1, 0, 0, 0, 1, 0, 0, 0, '.', 0, 0, 0, 1, 0, 0, 0)
	if !bytes.Equal(calls[2].body, domains) {
		t.Fatalf("SetLinkDomains under exit %x\nwant %x", calls[2].body, domains)
	}
	if want := append(bytes.Clone(index), 1, 0, 0, 0); !bytes.Equal(calls[3].body, want) {
		t.Fatalf("SetLinkDefaultRoute under exit %x", calls[3].body)
	}
	if err := r.SetExit(true); err != nil || members(f.take()) != "" {
		t.Fatal("the same exit applied again")
	}
	if err := r.SetExit(false); err != nil {
		t.Fatal(err)
	}
	calls = f.take()
	i := slices.IndexFunc(calls, func(c call) bool { return c.member == "SetLinkDefaultRoute" })
	if want := append(bytes.Clone(index), 0, 0, 0, 0); i < 0 || !bytes.Equal(calls[i].body, want) {
		t.Fatalf("exit lifted, default route kept: %s", members(calls))
	}
}

func TestResolvedExitRepair(t *testing.T) {
	f := newFakeBus(t)
	lo := loopback(t)
	r, err := NewResolved(f.path, lo.Name, []byte("home"), 53, 0, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	r.SetExit(true)
	if err := r.Integrate([]netip.Addr{netip.MustParseAddr("100.64.0.7")}); err != nil {
		t.Fatal(err)
	}
	f.take()
	if err := r.Refresh(); err != nil || members(f.take()) != "GetLink Get" {
		t.Fatal("an integrated exit was reapplied")
	}
	f.refuse["SetLinkDomains"] = true
	if err := r.SetExit(false); err == nil {
		t.Fatal("a refused revert reported success")
	}
	f.take()
	delete(f.refuse, "SetLinkDomains")
	if err := r.Refresh(); err != nil || members(f.take()) != "GetLink Get "+setLink {
		t.Fatalf("a routing domain left after exit was not repaired: %v", err)
	}
	if err := r.Refresh(); err != nil || members(f.take()) != "GetLink Get" {
		t.Fatal("still not settled after the repair")
	}
}

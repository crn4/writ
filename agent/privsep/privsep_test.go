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
	"sync/atomic"
	"testing"
	"time"

	"github.com/crn4/writ/params"
	"golang.org/x/sys/unix"
)

var network = params.ULA{0xfd, 1, 2, 3, 4, 5}

type recorder struct {
	added    []netip.Prefix
	fail     error
	listened []netip.Addr
	refuse   error
	served   [][]netip.Addr
	detached error
}

func (r *recorder) integrate(served []netip.Addr) error {
	r.served = append(r.served, slices.Clone(served))
	return r.detached
}

func (r *recorder) listen(a netip.Addr) (*os.File, *os.File, error) {
	if r.refuse != nil {
		return nil, nil, r.refuse
	}
	u, t, err := os.Pipe()
	if err != nil {
		return nil, nil, err
	}
	r.listened = append(r.listened, a)
	return u, t, nil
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

func parent(t testing.TB, ops Ops) *Parent {
	p, err := NewParent("writ0", network, ops)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func closeFiles(files []*os.File) {
	for _, f := range files {
		f.Close()
	}
}

func TestNewParentRefuses(t *testing.T) {
	r := &recorder{}
	for _, ops := range []Ops{{}, {Add: r.add, Refresh: func() error { return nil }}, {Add: r.add, Loopback: netip.MustParseAddr("fd01:203:405:aaaa::1")},
		{Add: r.add, Loopback: netip.MustParseAddr("100.64.3.4")}, {Add: r.add, Loopback: netip.MustParseAddr("::ffff:127.0.0.1")}} {
		if _, err := NewParent("writ0", network, ops); !errors.Is(err, ErrOps) {
			t.Errorf("%+v: %v", ops, err)
		}
	}
}

func TestParent(t *testing.T) {
	r := &recorder{}
	p := parent(t, Ops{Add: r.add, Listen: r.listen, Integrate: r.integrate})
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
		if _, _, _, err := p.handle(c.req); !errors.Is(err, c.want) {
			t.Fatalf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
	if len(r.added) != 2 || r.added[0] != netip.PrefixFrom(own6, 48) || r.added[1] != netip.PrefixFrom(own4, 10) {
		t.Fatalf("added %v", r.added)
	}
	failing := &recorder{fail: errors.New("no")}
	broken := parent(t, Ops{Add: failing.add, Listen: failing.listen})
	if _, _, _, err := broken.handle(req(own6)); err == nil {
		t.Fatal("a failed address was accepted")
	}
	if _, _, _, err := broken.handle(req(netip.MustParseAddr("fd01:203:405:aaaa::9"))); !errors.Is(err, ErrChanged) {
		t.Fatalf("a second address after a failed add: %v", err)
	}
	failing.fail = nil
	if _, _, _, err := broken.handle(req(own6)); err != nil || len(failing.added) != 1 {
		t.Fatalf("retrying the same address: %v %v", err, failing.added)
	}
}

func TestDNS(t *testing.T) {
	r := &recorder{}
	p := parent(t, Ops{Add: r.add, Listen: r.listen, Integrate: r.integrate})
	own6 := netip.MustParseAddr("fd01:203:405:aaaa::1")
	own4 := netip.MustParseAddr("100.64.3.4")
	resolver := func() byte {
		_, payload, _, err := p.handle([]byte{cmdResolver})
		if err != nil || len(payload) != 1 {
			t.Fatalf("resolver state: %v %v", payload, err)
		}
		return payload[0]
	}
	step := func(name string, request []byte, files int, want error) {
		t.Helper()
		got, _, after, err := p.handle(request)
		closeFiles(got)
		if len(got) != files || !errors.Is(err, want) {
			t.Fatalf("%s: %d files, %v; want %d, %v", name, len(got), err, files, want)
		}
		if (after != nil) != (files > 0) {
			t.Fatalf("%s: integration %v", name, after != nil)
		}
		if after != nil {
			before := len(r.served)
			if resolver() != 0 && before == 0 {
				t.Fatalf("%s: integrated before the sockets were sent", name)
			}
			after()
		}
	}
	step("before any address", []byte{cmdDNS}, 0, ErrNothing)
	step("with an argument", []byte{cmdDNS, 1}, 0, ErrRequest)
	step("own IPv6", req(own6), 0, nil)
	r.refuse = errors.New("address in use")
	step("a refused bind", []byte{cmdDNS}, 0, r.refuse)
	r.refuse = nil
	step("IPv6", []byte{cmdDNS}, 2, nil)
	if resolver() != 1 {
		t.Fatal("not integrated")
	}
	step("IPv6 again", []byte{cmdDNS}, 0, ErrNothing)
	step("own IPv4", req(own4), 0, nil)
	r.detached = errors.New("no resolver")
	step("IPv4", []byte{cmdDNS}, 2, nil)
	if resolver() != 0 {
		t.Fatal("a failed integration reported as integrated")
	}
	step("both again", []byte{cmdDNS}, 0, ErrNothing)
	if !slices.Equal(r.listened, []netip.Addr{own6, own4}) {
		t.Fatalf("listened on %v", r.listened)
	}
	if len(r.served) != 2 || !slices.Equal(r.served[0], []netip.Addr{own6}) || !slices.Equal(r.served[1], []netip.Addr{own6, own4}) {
		t.Fatalf("integrated %v", r.served)
	}
	q := parent(t, Ops{Add: (&recorder{}).add, Listen: func(a netip.Addr) (*os.File, *os.File, error) {
		if a.Is4() {
			return nil, nil, errors.New("no")
		}
		return os.Pipe()
	}})
	q.handle(req(own6))
	q.handle(req(own4))
	if files, _, after, err := q.handle([]byte{cmdDNS}); len(files) != 2 || err != nil || after != nil {
		t.Fatalf("one family refused: %d %v", len(files), err)
	} else {
		closeFiles(files)
	}
	if !q.dns6 || q.dns4 {
		t.Fatal("the refused family was marked as served")
	}
}

func TestDNSOnLoopback(t *testing.T) {
	for _, lo := range []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.53.0.1"), netip.MustParseAddr("::1")} {
		r := &recorder{}
		p := parent(t, Ops{Add: r.add, Listen: r.listen, Integrate: r.integrate, Loopback: lo})
		r.refuse = errors.New("address in use")
		if files, _, after, err := p.handle([]byte{cmdDNS}); len(files) != 0 || after != nil || !errors.Is(err, r.refuse) {
			t.Fatalf("%v: a refused bind: %d %v", lo, len(files), err)
		}
		r.refuse = nil
		files, _, after, err := p.handle([]byte{cmdDNS})
		closeFiles(files)
		if len(files) != 2 || err != nil || after == nil {
			t.Fatalf("%v: %d files, %v", lo, len(files), err)
		}
		after()
		p.handle(req(netip.MustParseAddr("fd01:203:405:aaaa::1")))
		p.handle(req(netip.MustParseAddr("100.64.3.4")))
		if files, _, _, err := p.handle([]byte{cmdDNS}); len(files) != 0 || !errors.Is(err, ErrNothing) {
			closeFiles(files)
			t.Fatalf("%v: served again or on the node's addresses: %d %v", lo, len(files), err)
		}
		if !slices.Equal(r.listened, []netip.Addr{lo}) || len(r.served) != 1 || !slices.Equal(r.served[0], []netip.Addr{lo}) {
			t.Fatalf("%v: listened on %v, integrated %v", lo, r.listened, r.served)
		}
	}
}

func TestRefresh(t *testing.T) {
	parentEnd, child, err := Pair()
	if err != nil {
		t.Fatal(err)
	}
	defer parentEnd.Close()
	defer child.Close()
	r := &recorder{}
	refreshed := make(chan struct{}, 16)
	var ok atomic.Bool
	p := parent(t, Ops{Add: r.add, Listen: r.listen, Integrate: r.integrate, Every: 20 * time.Millisecond, Refresh: func() error {
		refreshed <- struct{}{}
		if ok.Load() {
			return nil
		}
		return errors.New("not yet")
	}})
	go p.Serve(parentEnd)
	select {
	case <-refreshed:
		t.Fatal("refreshed with nothing served")
	case <-time.After(100 * time.Millisecond):
	}
	c, err := NewClient(child, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Address(netip.MustParseAddr("fd01:203:405::7")); err != nil {
		t.Fatal(err)
	}
	files, err := c.DNS()
	if err != nil {
		t.Fatal(err)
	}
	closeFiles(files)
	for range 3 {
		select {
		case <-refreshed:
		case <-time.After(5 * time.Second):
			t.Fatal("not refreshed while idle")
		}
	}
	if got, err := c.Resolver(); err != nil || got {
		t.Fatalf("a failed refresh reported as integrated: %v %v", got, err)
	}
	ok.Store(true)
	<-refreshed
	<-refreshed
	if got, err := c.Resolver(); err != nil || !got {
		t.Fatalf("a refresh that integrated: %v %v", got, err)
	}
}

func TestSlowParent(t *testing.T) {
	parentEnd, child, err := Pair()
	if err != nil {
		t.Fatal(err)
	}
	defer parentEnd.Close()
	r := &recorder{}
	slow := make(chan struct{})
	p := parent(t, Ops{Add: r.add, Listen: r.listen, Integrate: func(served []netip.Addr) error {
		<-slow
		return nil
	}})
	go p.Serve(parentEnd)
	c, err := NewClient(child, 200*time.Millisecond)
	child.Close()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Address(netip.MustParseAddr("fd01:203:405::7")); err != nil {
		t.Fatal(err)
	}
	files, err := c.DNS()
	if err != nil || len(files) != 2 {
		t.Fatalf("DNS before the integration finished: %v", err)
	}
	closeFiles(files)
	if _, err := c.Resolver(); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("a request while the parent integrates: %v", err)
	}
	close(slow)
	if ok, err := c.Resolver(); err != nil || !ok {
		t.Fatalf("the reply of a timed-out request was taken for the next: %v %v", ok, err)
	}
	if err := c.Address(netip.MustParseAddr("fd01:203:405::7")); err != nil {
		t.Fatalf("an address after a timed-out request: %v", err)
	}
}

func TestClientRefusesBadReplies(t *testing.T) {
	for _, c := range []struct {
		name    string
		files   int
		payload []byte
		call    func(*Client) error
	}{
		{"DNS with one descriptor", 1, nil, func(c *Client) error { _, err := c.DNS(); return err }},
		{"DNS with no descriptor", 0, nil, func(c *Client) error { _, err := c.DNS(); return err }},
		{"DNS with a payload", 2, []byte{1}, func(c *Client) error { _, err := c.DNS(); return err }},
		{"DNS with too many descriptors", maxFiles + 2, nil, func(c *Client) error { _, err := c.DNS(); return err }},
		{"an address with a descriptor", 1, nil, func(c *Client) error { return c.Address(netip.MustParseAddr("fd01:203:405::7")) }},
		{"a resolver state with a descriptor", 1, []byte{1}, func(c *Client) error { _, err := c.Resolver(); return err }},
		{"a resolver state out of range", 0, []byte{2}, func(c *Client) error { _, err := c.Resolver(); return err }},
	} {
		t.Run(c.name, func(t *testing.T) {
			parentEnd, child, err := Pair()
			if err != nil {
				t.Fatal(err)
			}
			defer parentEnd.Close()
			cl, err := NewClient(child, time.Second)
			child.Close()
			if err != nil {
				t.Fatal(err)
			}
			defer cl.Close()
			got := make(chan []*os.File, 1)
			go func() {
				var readers []*os.File
				defer func() { got <- readers }()
				buf := make([]byte, 64)
				n, err := parentEnd.Read(buf)
				if err != nil || n < headLen {
					return
				}
				var fds []int
				for range c.files {
					r, w, _ := os.Pipe()
					readers = append(readers, r)
					fds = append(fds, int(w.Fd()))
					defer w.Close()
				}
				var rights []byte
				if len(fds) > 0 {
					rights = unix.UnixRights(fds...)
				}
				parentEnd.WriteMsgUnix(append([]byte{replyOK, buf[1]}, c.payload...), rights, nil)
			}()
			if err := c.call(cl); !errors.Is(err, ErrFiles) {
				t.Fatalf("accepted: %v", err)
			}
			for _, r := range <-got {
				r.SetReadDeadline(time.Now().Add(time.Second))
				if _, err := r.Read(make([]byte, 1)); err != io.EOF {
					t.Fatalf("a refused descriptor was kept: %v", err)
				}
				r.Close()
			}
		})
	}
}

func TestServeAndClient(t *testing.T) {
	parentEnd, child, err := Pair()
	if err != nil {
		t.Fatal(err)
	}
	defer parentEnd.Close()
	r := &recorder{}
	done := make(chan error, 1)
	go func() { done <- parent(t, Ops{Add: r.add, Listen: r.listen, Integrate: r.integrate}).Serve(parentEnd) }()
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
	buf := make([]byte, 64)
	for _, raw := range [][]byte{nil, {cmdAddress}} {
		if _, err := c.c.Write(raw); err != nil {
			t.Fatal(err)
		}
		if n, err := c.c.Read(buf); err != nil || n < headLen || buf[0] != replyErr {
			t.Fatalf("a request of %d bytes: %v %v", len(raw), buf[:n], err)
		}
	}
	if err := c.Address(netip.MustParseAddr("fd01:203:405::7")); err != nil {
		t.Fatalf("the parent stopped after a short request: %v", err)
	}
	files, err := c.DNS()
	if err != nil || len(files) != 2 {
		t.Fatalf("DNS: %v %v", files, err)
	}
	for _, f := range files {
		if fl, err := unix.FcntlInt(f.Fd(), unix.F_GETFD, 0); err != nil || fl&unix.FD_CLOEXEC == 0 {
			t.Fatal("a received descriptor would be inherited")
		}
		f.Close()
	}
	if ok, err := c.Resolver(); err != nil || !ok {
		t.Fatalf("resolver: %v %v", ok, err)
	}
	if _, err := c.DNS(); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "no address left") {
		t.Fatalf("DNS again: %v", err)
	}
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	opened := openDescriptors()
	many := make([]int, 253)
	for i := range many {
		many[i] = int(pw.Fd())
	}
	for _, rights := range [][]int{many[:1], many} {
		if _, _, err := c.c.WriteMsgUnix([]byte{cmdDNS, 9}, unix.UnixRights(rights...), nil); err != nil {
			t.Fatal(err)
		}
		if n, err := c.c.Read(buf); err != nil || n < headLen || buf[0] != replyErr || buf[1] != 9 || !strings.Contains(string(buf[headLen:n]), "descriptors") {
			t.Fatalf("a request carrying %d descriptors: %q %v", len(rights), buf[:n], err)
		}
	}
	if now := openDescriptors(); now != opened {
		t.Fatalf("the parent kept descriptors it was sent: %d open, %d before", now, opened)
	}
	pw.Close()
	pr.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := pr.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("the parent kept the descriptor it was sent: %v", err)
	}
	pr.Close()
	c.Close()
	parentEnd.Close()
	<-done
	if len(r.added) != 1 {
		t.Fatalf("added %v", r.added)
	}
}

func openDescriptors() int {
	n := 0
	for fd := 0; fd < 4096; fd++ {
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err == nil {
			n++
		}
	}
	return n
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
		p := parent(t, Ops{Add: r.add, Listen: r.listen})
		p.handle(b)
		p.handle(b)
		files, _, _, _ := p.handle([]byte{cmdDNS})
		closeFiles(files)
		for _, a := range r.listened {
			if !slices.ContainsFunc(r.added, func(p netip.Prefix) bool { return p.Addr() == a }) {
				t.Fatalf("DNS on %v, not a configured address", a)
			}
		}
		for _, a := range r.added {
			in6 := a.Addr().Is6() && a.Bits() == 48 && [6]byte(a.Addr().AsSlice()[:6]) == [6]byte(network)
			in4 := a.Addr().Is4() && a.Bits() == 10 && params.CarrierGrade.Contains(a.Addr())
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

func TestKickAndPinned(t *testing.T) {
	parentEnd, child, err := Pair()
	if err != nil {
		t.Fatal(err)
	}
	defer parentEnd.Close()
	r := &recorder{}
	var reloads atomic.Int32
	var pinned []netip.Addr
	reloaded := make(chan struct{}, 8)
	var ticks atomic.Int32
	p := parent(t, Ops{Add: r.add, Pinned: func(a netip.Addr) { pinned = append(pinned, a) }, Reload: func() { reloads.Add(1); reloaded <- struct{}{} },
		Tick: func() { ticks.Add(1) }, Every: 20 * time.Millisecond})
	p.Kick()
	done := make(chan error, 1)
	go func() { done <- p.Serve(parentEnd) }()
	wait := func(what string) {
		select {
		case <-reloaded:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: no reload", what)
		}
	}
	wait("a kick before serving")
	time.Sleep(50 * time.Millisecond)
	p.Kick()
	wait("a kick while reading")
	p.Kick()
	p.Kick()
	wait("two kicks")
	c, err := NewClient(child, time.Second)
	child.Close()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range []string{"fd01:203:405::7", "fd01:203:405::7", "100.64.0.9"} {
		if err := c.Address(netip.MustParseAddr(a)); err != nil {
			t.Fatal(err)
		}
	}
	c.Close()
	parentEnd.Close()
	<-done
	if len(pinned) != 2 || pinned[0] != netip.MustParseAddr("fd01:203:405::7") || pinned[1] != netip.MustParseAddr("100.64.0.9") {
		t.Fatalf("pinned %v", pinned)
	}
	if n := reloads.Load(); n < 3 || n > 4 {
		t.Fatalf("%d reloads", n)
	}
	if ticks.Load() == 0 {
		t.Fatal("the tick never ran")
	}
}

func TestTickSurvivesAChattyChild(t *testing.T) {
	parentEnd, child, err := Pair()
	if err != nil {
		t.Fatal(err)
	}
	defer parentEnd.Close()
	r := &recorder{}
	var ticks atomic.Int32
	p := parent(t, Ops{Add: r.add, Tick: func() { ticks.Add(1) }, Every: 50 * time.Millisecond})
	done := make(chan error, 1)
	go func() { done <- p.Serve(parentEnd) }()
	c, err := NewClient(child, time.Second)
	child.Close()
	if err != nil {
		t.Fatal(err)
	}
	for start := time.Now(); time.Since(start) < 500*time.Millisecond; time.Sleep(5 * time.Millisecond) {
		c.Address(netip.MustParseAddr("fd01:203:405::7"))
	}
	c.Close()
	parentEnd.Close()
	<-done
	if n := ticks.Load(); n < 5 {
		t.Fatalf("%d ticks in 500ms of requests every 5ms", n)
	}
}

func TestParentBound(t *testing.T) {
	type call struct {
		on    bool
		epoch byte
	}
	var got []call
	p := parent(t, Ops{Add: (&recorder{}).add, Bound: func(on bool, e byte) error {
		got = append(got, call{on, e})
		if !on && e == 9 {
			return errors.New("still routed")
		}
		return nil
	}})
	for _, c := range []struct {
		req  []byte
		want error
	}{{[]byte{cmdBound, 1, 7}, nil}, {[]byte{cmdBound, 0, 8}, nil}, {[]byte{cmdBound, 2, 0}, ErrRequest}, {[]byte{cmdBound, 1}, ErrRequest}} {
		if _, _, _, err := p.handle(c.req); !errors.Is(err, c.want) {
			t.Fatalf("%v: %v", c.req, err)
		}
	}
	if len(got) != 2 || got[0] != (call{true, 7}) || got[1] != (call{false, 8}) {
		t.Fatalf("calls %v", got)
	}
	if _, _, _, err := p.handle([]byte{cmdBound, 0, 9}); err == nil {
		t.Fatal("an unbinding the parent could not confirm was answered OK")
	}
	q := parent(t, Ops{Add: (&recorder{}).add})
	if _, _, _, err := q.handle([]byte{cmdBound, 1, 0}); !errors.Is(err, ErrRefused) {
		t.Fatalf("a parent without Bound accepted: %v", err)
	}
}

func TestNewChildStartsUnbound(t *testing.T) {
	parentEnd, child, err := Pair()
	if err != nil {
		t.Fatal(err)
	}
	defer parentEnd.Close()
	calls := make(chan string, 4)
	go parent(t, Ops{Add: (&recorder{}).add, Child: func() { calls <- "child" }, Bound: func(bool, byte) error { calls <- "bound"; return nil }}).Serve(parentEnd)
	c, err := NewClient(child, time.Second)
	child.Close()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Bound(true, 1); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"child", "bound"} {
		select {
		case got := <-calls:
			if got != want {
				t.Fatalf("a child's binding was trusted before the parent reset it: got %s, want %s", got, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("the parent did not reset the binding of a new child")
		}
	}
}

func TestNudgeRunsTheTickNow(t *testing.T) {
	parentEnd, child, err := Pair()
	if err != nil {
		t.Fatal(err)
	}
	defer parentEnd.Close()
	defer child.Close()
	ticks := make(chan struct{}, 4)
	p := parent(t, Ops{Add: (&recorder{}).add, Tick: func() { ticks <- struct{}{} }, Every: time.Hour})
	go p.Serve(parentEnd)
	time.Sleep(50 * time.Millisecond)
	p.Nudge()
	select {
	case <-ticks:
	case <-time.After(5 * time.Second):
		t.Fatal("a nudge did not run the tick before the period")
	}
}

package reflex

import (
	"context"
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/relay"
	"github.com/crn4/writ/sig"
	"golang.zx2c4.com/wireguard/conn"
)

var chain = []byte("writ-test")

type fakeRelay struct {
	hellos atomic.Int32
	addr   netip.AddrPort
	nonce  relay.Nonce
	ack    func(relay.Nonce) relay.Nonce
	mu     sync.Mutex
	byID   map[op.KeyID]netip.AddrPort
	ids    map[netip.AddrPort]op.KeyID
}

func startRelay(t *testing.T, ack func(relay.Nonce) relay.Nonce) *fakeRelay {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	r := &fakeRelay{addr: c.LocalAddr().(*net.UDPAddr).AddrPort(), nonce: relay.Nonce{7, 7}, ack: ack,
		byID: map[op.KeyID]netip.AddrPort{}, ids: map[netip.AddrPort]op.KeyID{}}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			m := buf[:n]
			switch {
			case relay.IsHello(m):
				r.hellos.Add(1)
				c.WriteToUDPAddrPort(relay.AppendChallenge(nil, &r.nonce), from)
			case relay.IsRegister(m):
				reg, err := relay.DecodeRegister(m)
				if err != nil || reg.Nonce != r.nonce {
					continue
				}
				r.mu.Lock()
				r.byID[reg.Node.ID()], r.ids[from] = from, reg.Node.ID()
				r.mu.Unlock()
				a := r.ack(reg.Nonce)
				c.WriteToUDPAddrPort(relay.AppendAck(nil, &a), from)
			case relay.IsData(m):
				id, _, ok := relay.ParseData(m, 2048)
				r.mu.Lock()
				to, known := r.byID[*id]
				src, registered := r.ids[from]
				r.mu.Unlock()
				if ok && known && registered {
					*id = src
					c.WriteToUDPAddrPort(m, to)
				}
			}
		}
	}()
	return r
}

type node struct {
	*opened
	key sig.PrivateKey
	id  op.KeyID
}

func newNode(t *testing.T) *node {
	k, err := sig.GenerateKey(sig.Ed25519, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := k.Public()
	pk, err := op.NewPubKey(p.Alg(), p.AppendBytes(nil))
	if err != nil {
		t.Fatal(err)
	}
	return &node{opened: open(t), key: k, id: pk.ID()}
}

func (n *node) sign(nonce relay.Nonce) ([]byte, error) {
	p := n.key.Public()
	pk, _ := op.NewPubKey(p.Alg(), p.AppendBytes(nil))
	r := relay.Register{Node: pk, Nonce: nonce}
	if err := r.Sign(&n.key, chain, rand.Reader); err != nil {
		return nil, err
	}
	return r.Append(nil), nil
}

func (n *node) register(t *testing.T, r *fakeRelay) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	return n.b.Register(ctx, r.addr, n.sign)
}

func (n *node) endpoint(t *testing.T, r *fakeRelay, peer *node) conn.Endpoint {
	t.Helper()
	ep, err := n.b.ParseEndpoint(relay.Target(r.addr, &peer.id))
	if err != nil {
		t.Fatal(err)
	}
	return ep
}

func (n *node) receive(t *testing.T) ([]byte, string, bool) {
	t.Helper()
	select {
	case m := <-n.got:
		return m, <-n.from, true
	case <-time.After(time.Second):
		return nil, "", false
	}
}

func wgPacket(fill byte, n int) []byte {
	p := make([]byte, n)
	p[0] = 4
	for i := 16; i < n; i++ {
		p[i] = fill
	}
	return p
}

func TestRelayBothWays(t *testing.T) {
	r := startRelay(t, func(n relay.Nonce) relay.Nonce { return n })
	a, b := newNode(t), newNode(t)
	if err := a.register(t, r); err != nil {
		t.Fatal(err)
	}
	if err := b.register(t, r); err != nil {
		t.Fatal(err)
	}
	toB, toA := a.endpoint(t, r, b), b.endpoint(t, r, a)
	p := wgPacket(0xab, 160)
	if err := a.b.Send([][]byte{p, wgPacket(0xcd, 64)}, toB); err != nil {
		t.Fatal(err)
	}
	for _, want := range [][]byte{p, wgPacket(0xcd, 64)} {
		got, from, ok := b.receive(t)
		if !ok || string(got) != string(want) || from != toA.DstToString() {
			t.Fatalf("got %x from %q, want %x from %q", got, from, want, toA.DstToString())
		}
	}
	if err := b.b.Send([][]byte{p}, toA); err != nil {
		t.Fatal(err)
	}
	if got, from, ok := a.receive(t); !ok || string(got) != string(p) || from != toB.DstToString() {
		t.Fatalf("back: %x from %q", got, from)
	}
	if again, _ := a.b.ParseEndpoint(toB.DstToString()); again != toB {
		t.Fatal("parsing an endpoint's own string makes another endpoint")
	}
}

func TestRelayDropsUnknownSenders(t *testing.T) {
	r := startRelay(t, func(n relay.Nonce) relay.Nonce { return n })
	a, b, c := newNode(t), newNode(t), newNode(t)
	for _, n := range []*node{a, b, c} {
		if err := n.register(t, r); err != nil {
			t.Fatal(err)
		}
	}
	b.endpoint(t, r, a)
	if err := c.b.Send([][]byte{wgPacket(1, 64)}, c.endpoint(t, r, b)); err != nil {
		t.Fatal(err)
	}
	if got, _, ok := b.receive(t); ok {
		t.Fatalf("a packet from a node without a relay endpoint was delivered: %x", got)
	}
	fake, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer fake.Close()
	frame := append(relay.AppendHeader(nil, &a.id), wgPacket(1, 64)...)
	fake.WriteToUDPAddrPort(frame, b.addr())
	if got, _, ok := b.receive(t); ok {
		t.Fatalf("a frame from an address that is not the relay was delivered: %x", got)
	}
	if err := b.b.Send([][]byte{make([]byte, 2049)}, b.endpoint(t, r, a)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("an oversize packet: %v", err)
	}
	for _, s := range []string{"relay:00@127.0.0.1:1", "relay:" + string(make([]byte, 64)) + "@x", "relay:" + relay.Target(r.addr, &a.id)[6:70] + "@nowhere"} {
		if _, err := b.b.ParseEndpoint(s); err == nil {
			t.Fatalf("%q parsed", s)
		}
	}
}

func TestRegisterRefusals(t *testing.T) {
	r := startRelay(t, func(n relay.Nonce) relay.Nonce { n[0] ^= 1; return n })
	a := newNode(t)
	if err := a.register(t, r); !errors.Is(err, ErrRefused) {
		t.Fatalf("an ack for another nonce: %v", err)
	}
	silent, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if err := a.b.Register(ctx, silent.LocalAddr().(*net.UDPAddr).AddrPort(), a.sign); !errors.Is(err, ErrNoReply) {
		t.Fatalf("a silent relay: %v", err)
	}
	a.b.xmu.Lock()
	left := len(a.b.exchanges)
	a.b.xmu.Unlock()
	if a.b.exchanging.Load() != 0 || left != 0 {
		t.Fatal("an exchange outlived its call")
	}
}

type sink struct {
	conn.Bind
	sent int
}

func (s *sink) Send(bufs [][]byte, _ conn.Endpoint) error { s.sent += len(bufs); return nil }
func (s *sink) ParseEndpoint(v string) (conn.Endpoint, error) {
	a, err := netip.ParseAddrPort(v)
	return &conn.StdNetEndpoint{AddrPort: a}, err
}

func TestRelayNoAllocs(t *testing.T) {
	if race {
		t.Skip("sync.Pool drops items under the race detector")
	}
	s := &sink{}
	b := NewBind(s, 2048)
	peer := op.KeyID{3}
	via := ap("192.0.2.7:26662")
	ep, err := b.ParseEndpoint(relay.Target(via, &peer))
	if err != nil {
		t.Fatal(err)
	}
	out := [][]byte{wgPacket(1, 1200), wgPacket(2, 1200)}
	b.Send(out, ep)
	if a := testing.AllocsPerRun(100, func() {
		if err := b.Send(out, ep); err != nil {
			t.Fatal(err)
		}
	}); a != 0 {
		t.Fatalf("%v allocations per relayed send", a)
	}
	frame := append(relay.AppendHeader(nil, &peer), wgPacket(4, 1200)...)
	bufs, sizes, eps := frames(frame)
	from := &conn.StdNetEndpoint{AddrPort: via}
	f := b.wrap(func(bf [][]byte, sz []int, e []conn.Endpoint) (int, error) {
		sz[0] = copy(bf[0], frame)
		e[0] = from
		return 1, nil
	})
	if a := testing.AllocsPerRun(100, func() {
		if k, _ := f(bufs, sizes, eps); k != 1 || sizes[0] != 1200 || eps[0] != ep {
			t.Fatal("not unwrapped")
		}
	}); a != 0 {
		t.Fatalf("%v allocations per relayed receive", a)
	}
}

func TestHelloKeepsTheMapping(t *testing.T) {
	r1, r2 := startRelay(t, func(n relay.Nonce) relay.Nonce { return n }), startRelay(t, func(n relay.Nonce) relay.Nonce { return n })
	a := newNode(t)
	a.b.Hello([]netip.AddrPort{r1.addr, r2.addr})
	deadline := time.Now().Add(time.Second)
	for (r1.hellos.Load() == 0 || r2.hellos.Load() == 0) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if r1.hellos.Load() != 1 || r2.hellos.Load() != 1 {
		t.Fatalf("hellos %d %d", r1.hellos.Load(), r2.hellos.Load())
	}
	if got, _, ok := a.receive(t); ok {
		t.Fatalf("a challenge reached WireGuard: %x", got)
	}
}

func TestRelayAcceptsLargerPeers(t *testing.T) {
	r := startRelay(t, func(n relay.Nonce) relay.Nonce { return n })
	a, b := newNode(t), newNode(t)
	b.opened = openMax(t, 1312)
	a.register(t, r)
	b.register(t, r)
	b.endpoint(t, r, a)
	big := wgPacket(9, 1488)
	if err := a.b.Send([][]byte{big}, a.endpoint(t, r, b)); err != nil {
		t.Fatal(err)
	}
	if got, _, ok := b.receive(t); !ok || string(got) != string(big) {
		t.Fatal("a packet above this node's own limit but within its buffer was dropped")
	}
}

func TestKeepRelaysForgetsFormerPeers(t *testing.T) {
	r := startRelay(t, func(n relay.Nonce) relay.Nonce { return n })
	a, b := newNode(t), newNode(t)
	a.register(t, r)
	b.register(t, r)
	b.endpoint(t, r, a)
	b.b.KeepRelays(map[op.KeyID]sig.PublicKey{})
	if err := a.b.Send([][]byte{wgPacket(5, 64)}, a.endpoint(t, r, b)); err != nil {
		t.Fatal(err)
	}
	if got, _, ok := b.receive(t); ok {
		t.Fatalf("a frame from a former peer was delivered: %x", got)
	}
	b.b.KeepRelays(map[op.KeyID]sig.PublicKey{a.id: a.pub()})
	b.endpoint(t, r, a)
	if err := a.b.Send([][]byte{wgPacket(6, 64)}, a.endpoint(t, r, b)); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := b.receive(t); !ok {
		t.Fatal("a frame from a current peer was dropped")
	}
}

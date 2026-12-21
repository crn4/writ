package reach

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crn4/writ/endpoint"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/relay"
	"github.com/crn4/writ/sig"
)

var (
	chain   = []byte("writ-test")
	network = params.ULA{0xfd, 1, 2, 3, 4, 5}
)

func ap(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

func TestUsable(t *testing.T) {
	p := Policy{Network: network}
	for s, want := range map[string]bool{
		"203.0.113.1:51820":         true,
		"192.168.1.10:51820":        true,
		"[2001:db8::1]:51820":       true,
		"127.0.0.1:51820":           false,
		"[::1]:51820":               false,
		"100.64.0.1:51820":          false,
		"100.127.255.254:51820":     false,
		"[fd01:203:405::7]:51820":   false,
		"[fd01:203:406::7]:51820":   true,
		"169.254.0.1:51820":         false,
		"203.0.113.1:0":             false,
		"[fe80::1]:51820":           false,
		"0.0.0.0:51820":             false,
		"255.255.255.255:51820":     false,
		"[::ffff:203.0.113.1]:5182": false,
	} {
		if got := p.Usable(ap(s)); got != want {
			t.Errorf("%s: %v, want %v", s, got, want)
		}
	}
	p.Loopback = true
	if !p.Usable(ap("127.0.0.1:51820")) {
		t.Fatal("loopback refused when allowed")
	}
}

func TestCandidates(t *testing.T) {
	ip := netip.MustParseAddr
	p := Policy{Discover: true, Skip: []string{"docker", "utun"}, Own: "writ0", Network: network,
		Advertise: []netip.AddrPort{ap("198.51.100.7:4000"), ap("127.0.0.1:4000")}}
	ifcs := []Interface{
		{Name: "lo0", Up: true, Addrs: []netip.Addr{ip("127.0.0.1"), ip("::1")}},
		{Name: "en0", Up: true, Addrs: []netip.Addr{ip("192.168.1.10"), ip("fe80::1"), ip("2001:db8::10"), ip("192.168.1.10")}},
		{Name: "en1", Up: false, Addrs: []netip.Addr{ip("10.0.0.5")}},
		{Name: "docker0", Up: true, Addrs: []netip.Addr{ip("172.17.0.1")}},
		{Name: "utun3", Up: true, Addrs: []netip.Addr{ip("10.8.0.2")}},
		{Name: "writ0", Up: true, Addrs: []netip.Addr{ip("100.64.0.7"), ip("fd01:203:405::7"), ip("10.9.9.9")}},
		{Name: "en2", Up: true, Addrs: []netip.Addr{ip("100.64.3.3"), ip("fd01:203:405::9")}},
	}
	got := p.Candidates(51820, &Local{Interfaces: ifcs})
	want := []netip.AddrPort{ap("198.51.100.7:4000"), ap("192.168.1.10:51820"), ap("[2001:db8::10]:51820")}
	if !slices.Equal(got, want) {
		t.Fatalf("candidates %v, want %v", got, want)
	}
	refl := ap("203.0.113.9:61000")
	got = p.Candidates(51820, &Local{Reflexive: refl, Interfaces: ifcs})
	if withRefl := append([]netip.AddrPort{want[0], refl}, want[1:]...); !slices.Equal(got, withRefl) {
		t.Fatalf("with a reflexive address %v, want %v", got, withRefl)
	}
	for _, bad := range []netip.AddrPort{ap("100.64.1.1:61000"), ap("[fd01:203:405::1]:61000"), ap("203.0.113.9:0"), want[0]} {
		if got := p.Candidates(51820, &Local{Reflexive: bad, Interfaces: ifcs}); !slices.Equal(got, want) {
			t.Fatalf("reflexive %v gave %v", bad, got)
		}
	}
	p.Discover = false
	if got := p.Candidates(51820, &Local{Interfaces: ifcs}); !slices.Equal(got, want[:1]) {
		t.Fatalf("without discovery %v", got)
	}
	if got := p.Candidates(51820, &Local{Reflexive: refl, Interfaces: ifcs}); !slices.Equal(got, []netip.AddrPort{want[0], refl}) {
		t.Fatalf("without discovery, with a reflexive address %v", got)
	}
	var many []netip.Addr
	for i := range 20 {
		many = append(many, netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)}))
	}
	p.Discover, p.Advertise = true, nil
	if got := p.Candidates(1, &Local{Interfaces: []Interface{{Name: "en0", Up: true, Addrs: many}}}); len(got) != endpoint.MaxAddrs {
		t.Fatalf("%d candidates, want %d", len(got), endpoint.MaxAddrs)
	}
}

func TestSeq(t *testing.T) {
	path := filepath.Join(t.TempDir(), "endpoint.seq")
	s, err := OpenSeq(path)
	if err != nil {
		t.Fatal(err)
	}
	for want := uint64(1); want <= 3; want++ {
		if got, err := s.Next(); err != nil || got != want {
			t.Fatalf("next %d %v, want %d", got, err, want)
		}
	}
	s, err = OpenSeq(path)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.Next(); err != nil || got != 4 {
		t.Fatalf("after reopening %d %v", got, err)
	}
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenSeq(path); !errors.Is(err, ErrSeq) {
		t.Fatalf("damaged file: %v", err)
	}
}

type node struct {
	key sig.PrivateKey
	pub op.PubKey
	wg  [32]byte
}

func newNode(t *testing.T, wg byte) *node {
	k, err := sig.GenerateKey(sig.Ed25519, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := k.Public()
	pk, err := op.NewPubKey(p.Alg(), p.AppendBytes(nil))
	if err != nil {
		t.Fatal(err)
	}
	return &node{key: k, pub: pk, wg: [32]byte{wg}}
}

func (n *node) peer(t *testing.T) Peer {
	k, err := sig.ParsePublicKey(n.pub.Alg, n.pub.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return Peer{ID: n.pub.ID(), Key: k, WireGuard: n.wg}
}

func (n *node) record(t *testing.T, seq uint64, chainID []byte, addrs ...string) *endpoint.Record {
	r := endpoint.Record{Node: n.pub, Seq: seq, Height: 5, HeaderHash: [32]byte{5}}
	as := make([]netip.AddrPort, len(addrs))
	for i := range addrs {
		as[i] = ap(addrs[i])
	}
	if err := r.SetAddrs(as); err != nil {
		t.Fatal(err)
	}
	if err := r.Sign(&n.key, chainID, rand.Reader); err != nil {
		t.Fatal(err)
	}
	return &r
}

type fakeAnchor struct {
	mu        sync.Mutex
	published [][]byte
	queries   [][]byte
	answer    []*endpoint.Record
	raw       []byte
	err       error
	block     bool
	onQuery   func()
}

func (f *fakeAnchor) Publish(ctx context.Context, b []byte) error {
	if f.block {
		<-ctx.Done()
		return ctx.Err()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.published = append(f.published, b)
	return f.err
}

func (f *fakeAnchor) Query(ctx context.Context, b []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if f.onQuery != nil {
		f.onQuery()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.queries = append(f.queries, b)
	if f.raw != nil {
		return f.raw, f.err
	}
	return endpoint.AppendAnswer(nil, f.answer), f.err
}

type sets struct {
	mu   sync.Mutex
	got  map[[32]byte][]string
	held map[[32]byte]time.Time
}

func (s *sets) set(ts []Target, live []time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range ts {
		s.got[ts[i].WireGuard] = append(s.got[ts[i].WireGuard], ts[i].Addr)
		if live != nil && s.held != nil {
			live[i] = s.held[ts[i].WireGuard]
		}
	}
	return nil
}

func TestRoundTrustsOnlyPeersRecords(t *testing.T) {
	self, peer, other, stranger := newNode(t, 1), newNode(t, 2), newNode(t, 3), newNode(t, 4)
	seq, err := OpenSeq(filepath.Join(t.TempDir(), "seq"))
	if err != nil {
		t.Fatal(err)
	}
	forged := peer.record(t, 9, chain, "203.0.113.66:1")
	forged.SetAddrs([]netip.AddrPort{ap("203.0.113.99:1")})
	good, honest, evil, unusable, oversize := &fakeAnchor{}, &fakeAnchor{}, &fakeAnchor{}, &fakeAnchor{}, &fakeAnchor{}
	good.answer = []*endpoint.Record{peer.record(t, 5, chain, "127.0.0.1:1", "[fd01:203:405::1]:1", "203.0.113.2:51820"), other.record(t, 30, chain, "203.0.113.31:1")}
	honest.answer = []*endpoint.Record{peer.record(t, 4, chain, "203.0.113.4:51820"), stranger.record(t, 30, chain, "203.0.113.30:1")}
	evil.answer = []*endpoint.Record{forged, peer.record(t, 20, []byte("writ-other"), "203.0.113.20:1")}
	unusable.answer = []*endpoint.Record{other.record(t, 40, chain, "100.64.0.9:1")}
	oversize.answer = []*endpoint.Record{peer.record(t, 50, chain, "203.0.113.50:1"), other.record(t, 50, chain, "203.0.113.51:1"), stranger.record(t, 50, chain, "203.0.113.52:1")}
	var book Book
	s := &sets{got: map[[32]byte][]string{}}
	w := New(Config{ChainID: chain, Key: &self.key, Timeout: time.Second, MaxTargets: 16, Anchors: []Anchor{good, honest, evil, unusable, oversize}, Seq: seq, Book: &book, Set: s.set,
		Log: slog.New(slog.DiscardHandler), Policy: Policy{Network: network, Advertise: []netip.AddrPort{ap("198.51.100.1:51820")}}})
	snap := &Snapshot{Self: self.pub, Height: 5, Hash: [32]byte{5}, Port: 51820, Peers: []Peer{peer.peer(t), other.peer(t)}}
	if err := w.Round(context.Background(), snap, &Local{}); err != nil {
		t.Fatal(err)
	}
	if a, ok := book.Endpoint(&peer.wg); !ok || a != "203.0.113.2:51820" {
		t.Fatalf("peer endpoint %v %v, want the first usable address of its highest valid record", a, ok)
	}
	if a, ok := book.Endpoint(&other.wg); !ok || a != "203.0.113.31:1" {
		t.Fatalf("other endpoint %v %v", a, ok)
	}
	if _, ok := book.Endpoint(&stranger.wg); ok {
		t.Fatal("a record of a node that is not a peer was used")
	}
	if len(s.got[peer.wg]) != 1 || len(s.got[other.wg]) != 1 {
		t.Fatalf("set calls %v", s.got)
	}
	for _, a := range []*fakeAnchor{good, honest, evil, unusable, oversize} {
		if len(a.published) != 1 || len(a.queries) != 1 {
			t.Fatalf("published %d, queried %d", len(a.published), len(a.queries))
		}
		r, err := endpoint.DecodeRecord(a.published[0])
		k, _ := sig.ParsePublicKey(self.pub.Alg, self.pub.Bytes)
		if err != nil || r.Seq != 1 || r.Height != 5 || r.HeaderHash != ([32]byte{5}) || !r.Verify(&k, chain, nil) || !slices.Equal(r.Addrs(), []netip.AddrPort{ap("198.51.100.1:51820")}) {
			t.Fatalf("published record %+v %v", r, err)
		}
		q, err := endpoint.DecodeQuery(a.queries[0], 4)
		if err != nil || len(q.Targets) != 2 || !q.Verify(&k, chain, nil) {
			t.Fatalf("query %+v %v", q, err)
		}
	}
	good.answer = []*endpoint.Record{peer.record(t, 3, chain, "203.0.113.3:1")}
	honest.answer, evil.answer, unusable.answer, oversize.answer, evil.raw = nil, nil, nil, nil, []byte{0xff, 0x00}
	honest.err, unusable.err, oversize.err = errors.New("down"), errors.New("down"), errors.New("down")
	if err := w.Round(context.Background(), snap, &Local{}); err != nil {
		t.Fatal(err)
	}
	if a, _ := book.Endpoint(&peer.wg); a != "203.0.113.2:51820" || len(s.got[peer.wg]) != 1 {
		t.Fatalf("an older record replaced the endpoint: %v, sets %v", a, s.got[peer.wg])
	}
	good.answer = []*endpoint.Record{peer.record(t, 6, chain, "203.0.113.6:1")}
	if err := w.Round(context.Background(), snap, &Local{}); err != nil {
		t.Fatal(err)
	}
	if a, _ := book.Endpoint(&peer.wg); a != "203.0.113.6:1" || len(s.got[peer.wg]) != 2 {
		t.Fatalf("a newer record was not used: %v, sets %v", a, s.got[peer.wg])
	}
	snap.Peers = snap.Peers[:1]
	if err := w.Round(context.Background(), snap, &Local{}); err != nil {
		t.Fatal(err)
	}
	if _, ok := book.Endpoint(&other.wg); ok {
		t.Fatal("a node that is no longer a peer kept its endpoint")
	}
	snap.Peers = append(snap.Peers, other.peer(t))
	good.answer = []*endpoint.Record{other.record(t, 2, chain, "203.0.113.32:1")}
	if err := w.Round(context.Background(), snap, &Local{}); err != nil {
		t.Fatal(err)
	}
	if a, _ := book.Endpoint(&other.wg); a != "203.0.113.32:1" {
		t.Fatalf("a returning peer is judged by records from before it left: %v", a)
	}
}

func TestRoundWithoutHead(t *testing.T) {
	w := New(Config{})
	if err := w.Round(context.Background(), &Snapshot{}, &Local{}); !errors.Is(err, ErrNoHead) {
		t.Fatalf("got %v", err)
	}
}

func TestRoundSurvivesSilentAnchorAndRotatesTargets(t *testing.T) {
	self, p1, p2 := newNode(t, 1), newNode(t, 2), newNode(t, 3)
	seq, err := OpenSeq(filepath.Join(t.TempDir(), "seq"))
	if err != nil {
		t.Fatal(err)
	}
	silent, good := &fakeAnchor{block: true}, &fakeAnchor{}
	good.answer = []*endpoint.Record{p1.record(t, 1, chain, "203.0.113.1:1")}
	var book Book
	s := &sets{got: map[[32]byte][]string{}}
	w := New(Config{ChainID: chain, Key: &self.key, Timeout: 200 * time.Millisecond, MaxTargets: 1, Anchors: []Anchor{silent, good}, Seq: seq,
		Book: &book, Set: s.set, Log: slog.New(slog.DiscardHandler), Policy: Policy{Network: network, Advertise: []netip.AddrPort{ap("198.51.100.1:1")}}})
	peers := []Peer{p1.peer(t), p2.peer(t)}
	slices.SortFunc(peers, func(a, b Peer) int { return bytes.Compare(a.ID[:], b.ID[:]) })
	snap := &Snapshot{Self: self.pub, Height: 5, Hash: [32]byte{5}, Port: 1, Peers: peers}
	var asked []op.KeyID
	for range 2 {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		err := w.Round(ctx, snap, &Local{})
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		if len(good.queries) == 0 {
			t.Fatal("the query did not reach the answering anchor")
		}
		q, err := endpoint.DecodeQuery(good.queries[len(good.queries)-1], 4)
		if err != nil || len(q.Targets) != 1 {
			t.Fatalf("query %v %v", q.Targets, err)
		}
		asked = append(asked, q.Targets[0])
	}
	if asked[0] == asked[1] {
		t.Fatal("the rounds asked for the same chunk")
	}
	if _, ok := book.Endpoint(&p1.wg); !ok {
		t.Fatal("a silent anchor kept the node from learning endpoints")
	}
}

func TestRoundReportsNoAnswer(t *testing.T) {
	self, peer := newNode(t, 1), newNode(t, 2)
	seq, err := OpenSeq(filepath.Join(t.TempDir(), "seq"))
	if err != nil {
		t.Fatal(err)
	}
	down := &fakeAnchor{err: errors.New("down")}
	w := New(Config{ChainID: chain, Key: &self.key, Timeout: time.Second, MaxTargets: 4, Anchors: []Anchor{down, &fakeAnchor{raw: []byte{0xff}}}, Seq: seq,
		Book: &Book{}, Set: (&sets{got: map[[32]byte][]string{}}).set, Log: slog.New(slog.DiscardHandler)})
	if err := w.Round(context.Background(), &Snapshot{Self: self.pub, Height: 1, Peers: []Peer{peer.peer(t)}}, &Local{}); !errors.Is(err, ErrNoAnswer) {
		t.Fatalf("got %v", err)
	}
}

func TestHTTP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/endpoint":
			http.Error(w, "slow down", http.StatusTooManyRequests)
		case "/endpoints":
			w.Write(make([]byte, 65))
		}
	}))
	defer srv.Close()
	h := NewHTTP(srv.URL, &http.Client{}, 64)
	if err := h.Publish(context.Background(), []byte{1}); err == nil {
		t.Fatal("a refused publish succeeded")
	}
	if _, err := h.Query(context.Background(), []byte{1}); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("an oversize answer: %v", err)
	}
	if b, err := NewHTTP(srv.URL, &http.Client{}, 65).Query(context.Background(), []byte{1}); err != nil || len(b) != 65 {
		t.Fatalf("an answer at the limit: %d %v", len(b), err)
	}
}

func TestRotate(t *testing.T) {
	self, peer, single := newNode(t, 1), newNode(t, 2), newNode(t, 3)
	seq, err := OpenSeq(filepath.Join(t.TempDir(), "seq"))
	if err != nil {
		t.Fatal(err)
	}
	a, b, c, d := "203.0.113.1:1", "203.0.113.2:2", "203.0.113.3:3", "203.0.113.4:4"
	an := &fakeAnchor{answer: []*endpoint.Record{peer.record(t, 1, chain, a, "100.64.0.1:1", b, c), single.record(t, 1, chain, a)}}
	at := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	var book Book
	s := &sets{got: map[[32]byte][]string{}}
	w := New(Config{ChainID: chain, Key: &self.key, Timeout: time.Second, MaxTargets: 16, Switch: 5 * time.Second, Session: 200 * time.Second,
		Now: func() time.Time { return at }, Anchors: []Anchor{an}, Seq: seq, Book: &book, Set: s.set, Log: slog.New(slog.DiscardHandler), Policy: Policy{Network: network}})
	snap := &Snapshot{Self: self.pub, Height: 5, Hash: [32]byte{5}, Port: 51820, Peers: []Peer{peer.peer(t), single.peer(t)}}
	round := func() {
		t.Helper()
		if err := w.Round(context.Background(), snap, &Local{}); err != nil {
			t.Fatal(err)
		}
	}
	endpointIs := func(n *node, want string) {
		t.Helper()
		if got, _ := book.Endpoint(&n.wg); got != want {
			t.Fatalf("endpoint %v, want %s (sets %v)", got, want, s.got[n.wg])
		}
	}
	var tx, stx uint64
	var last time.Time
	tick := func(after time.Duration, sent bool) {
		t.Helper()
		at = at.Add(after)
		if sent {
			tx += 148
		}
		stx += 148
		w.Rotate(snap, []Stat{{WireGuard: peer.wg, Last: last, Tx: tx}, {WireGuard: single.wg, Tx: stx}})
	}
	round()
	endpointIs(peer, a)
	tick(time.Second, false)
	tick(time.Second, true)
	tick(3*time.Second, true)
	endpointIs(peer, a)
	tick(time.Second, true)
	endpointIs(peer, b)
	tick(2*time.Second, true)
	last = at
	tick(time.Second, true)
	for i := range 15 {
		tick(10*time.Second, i%3 == 0)
	}
	endpointIs(peer, b)
	for range 10 {
		tick(10*time.Second, false)
	}
	endpointIs(peer, b)
	tick(time.Second, true)
	tick(3*time.Second, true)
	endpointIs(peer, b)
	tick(2*time.Second, true)
	endpointIs(peer, c)
	endpointIs(single, a)
	if n := len(s.got[peer.wg]); n != 3 || len(s.got[single.wg]) != 1 {
		t.Fatalf("set calls %v", s.got)
	}
	tick(time.Second, true)
	an.answer = []*endpoint.Record{peer.record(t, 2, chain, d, c)}
	round()
	endpointIs(peer, c)
	tick(5*time.Second, true)
	endpointIs(peer, d)
	an.answer = []*endpoint.Record{peer.record(t, 3, chain, b, a)}
	round()
	endpointIs(peer, b)
	tick(time.Second, true)
	last = at.Add(-time.Hour)
	for i := range 15 {
		tick(10*time.Second, i%3 == 0)
	}
	endpointIs(peer, b)
	an.answer = []*endpoint.Record{peer.record(t, 4, chain, c, d)}
	round()
	endpointIs(peer, c)
	tick(time.Second, true)
	tick(5*time.Second, true)
	endpointIs(peer, d)
	last = at
	tick(time.Second, true)
	tick(10*time.Second, true)
	endpointIs(peer, d)
	last, tx = time.Time{}, 0
	tick(time.Second, false)
	tick(time.Second, true)
	tick(5*time.Second, true)
	endpointIs(peer, c)
}

func TestRotateThroughRelays(t *testing.T) {
	self, peer, silent := newNode(t, 1), newNode(t, 2), newNode(t, 3)
	seq, err := OpenSeq(filepath.Join(t.TempDir(), "seq"))
	if err != nil {
		t.Fatal(err)
	}
	r1, r2 := ap("192.0.2.1:26662"), ap("192.0.2.2:26662")
	an := &fakeAnchor{answer: []*endpoint.Record{peer.record(t, 1, chain, "203.0.113.1:1")}}
	at := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	var book Book
	s := &sets{got: map[[32]byte][]string{}}
	w := New(Config{ChainID: chain, Key: &self.key, Timeout: time.Second, MaxTargets: 16, Switch: 5 * time.Second, Session: 200 * time.Second,
		Now: func() time.Time { return at }, Anchors: []Anchor{an}, Relays: []netip.AddrPort{r1, r2}, Seq: seq, Book: &book, Set: s.set,
		Log: slog.New(slog.DiscardHandler), Policy: Policy{Network: network}})
	pp, sp := peer.peer(t), silent.peer(t)
	snap := &Snapshot{Self: self.pub, Height: 5, Hash: [32]byte{5}, Port: 51820, Peers: []Peer{pp, sp}}
	if err := w.Round(context.Background(), snap, &Local{}); err != nil {
		t.Fatal(err)
	}
	is := func(n *node, want string) {
		t.Helper()
		if got, _ := book.Endpoint(&n.wg); got != want {
			t.Fatalf("endpoint %q, want %q", got, want)
		}
	}
	is(peer, "203.0.113.1:1")
	is(silent, relay.Target(r1, &sp.ID))
	var tx uint64
	step := func() {
		t.Helper()
		tx += 148
		at = at.Add(6 * time.Second)
		w.Rotate(snap, []Stat{{WireGuard: peer.wg, Tx: tx}})
	}
	dead := func() {
		t.Helper()
		step()
		step()
	}
	dead()
	is(peer, relay.Target(r1, &pp.ID))
	an.answer = []*endpoint.Record{peer.record(t, 2, chain, "203.0.113.9:1", "203.0.113.1:1")}
	if err := w.Round(context.Background(), snap, &Local{}); err != nil {
		t.Fatal(err)
	}
	is(peer, relay.Target(r1, &pp.ID))
	if rs := w.Relayed(snap); len(rs) != 1 || rs[0].ID != pp.ID || !slices.Equal(rs[0].Addrs, []netip.AddrPort{ap("203.0.113.9:1"), ap("203.0.113.1:1")}) {
		t.Fatalf("relayed %+v", rs)
	}
	w.Direct(snap, pp.ID, ap("198.51.100.1:1"))
	is(peer, relay.Target(r1, &pp.ID))
	w.Direct(snap, pp.ID, ap("203.0.113.1:1"))
	is(peer, "203.0.113.1:1")
	if rs := w.Relayed(snap); len(rs) != 0 {
		t.Fatalf("a direct peer is listed as relayed: %+v", rs)
	}
	w.Direct(snap, pp.ID, ap("203.0.113.9:1"))
	is(peer, "203.0.113.1:1")
	dead()
	is(peer, relay.Target(r1, &pp.ID))
	step()
	is(peer, relay.Target(r2, &pp.ID))
	step()
	is(peer, "203.0.113.9:1")
	at = at.Add(time.Second)
	w.Rotate(snap, []Stat{{WireGuard: peer.wg, Tx: tx, Last: at, Relayed: true}})
	if rs := w.Relayed(snap); len(rs) != 1 || rs[0].ID != pp.ID {
		t.Fatalf("a peer wireguard-go moved onto a relay is not listed: %+v", rs)
	}
	before := len(s.got[peer.wg])
	w.Direct(snap, pp.ID, ap("203.0.113.9:1"))
	if got := s.got[peer.wg]; len(got) != before+1 || got[len(got)-1] != "203.0.113.9:1" {
		t.Fatalf("the direct address was not set again on the device: %v", got)
	}
	if rs := w.Relayed(snap); len(rs) != 0 {
		t.Fatalf("still listed after going direct: %+v", rs)
	}
	an.answer = []*endpoint.Record{silent.record(t, 1, chain, "203.0.113.50:1")}
	if err := w.Round(context.Background(), snap, &Local{}); err != nil {
		t.Fatal(err)
	}
	is(silent, relay.Target(r1, &sp.ID))
	w.Direct(snap, sp.ID, ap("203.0.113.50:1"))
	is(silent, "203.0.113.50:1")
}

type relayPair struct {
	t      *testing.T
	w      *Worker
	an     *fakeAnchor
	book   *Book
	snap   *Snapshot
	peer   *node
	id     op.KeyID
	at     time.Time
	tx     uint64
	last   time.Time
	relay  string
	direct []netip.AddrPort
}

func newRelayPair(t *testing.T) *relayPair {
	self, peer := newNode(t, 1), newNode(t, 2)
	seq, err := OpenSeq(filepath.Join(t.TempDir(), "seq"))
	if err != nil {
		t.Fatal(err)
	}
	r1 := ap("192.0.2.1:26662")
	p := &relayPair{t: t, an: &fakeAnchor{}, book: &Book{}, peer: peer, at: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
		direct: []netip.AddrPort{ap("10.8.0.2:51820"), ap("203.0.113.1:51820")}}
	s := &sets{got: map[[32]byte][]string{}}
	p.w = New(Config{ChainID: chain, Key: &self.key, Timeout: time.Second, MaxTargets: 16, Switch: 10 * time.Second, Session: 200 * time.Second,
		Now: func() time.Time { return p.at }, Anchors: []Anchor{p.an}, Relays: []netip.AddrPort{r1}, Seq: seq, Book: p.book, Set: s.set,
		Log: slog.New(slog.DiscardHandler), Policy: Policy{Network: network}})
	pp := peer.peer(t)
	p.id = pp.ID
	p.relay = relay.Target(r1, &pp.ID)
	p.snap = &Snapshot{Self: self.pub, Height: 5, Hash: [32]byte{5}, Port: 51820, Peers: []Peer{pp}}
	p.round()
	p.is(p.relay)
	if rs := p.w.Learned(p.snap); len(rs) != 0 {
		t.Fatalf("a round without a record asks for a direct retry: %+v", rs)
	}
	return p
}

func (p *relayPair) round() {
	p.t.Helper()
	if err := p.w.Round(context.Background(), p.snap, &Local{}); err != nil {
		p.t.Fatal(err)
	}
}

func (p *relayPair) record(seq uint64) {
	p.t.Helper()
	p.an.answer = []*endpoint.Record{p.peer.record(p.t, seq, chain, p.direct[0].String(), p.direct[1].String())}
	p.round()
}

func (p *relayPair) is(want string) {
	p.t.Helper()
	if got, _ := p.book.Endpoint(&p.peer.wg); got != want {
		p.t.Fatalf("endpoint %q, want %q", got, want)
	}
}

func (p *relayPair) tick(after time.Duration) {
	p.t.Helper()
	p.at = p.at.Add(after)
	p.tx += 148
	e, _ := p.book.Endpoint(&p.peer.wg)
	p.w.Rotate(p.snap, []Stat{{WireGuard: p.peer.wg, Last: p.last, Tx: p.tx, Relayed: strings.HasPrefix(e, relay.TargetPrefix)}})
}

func (p *relayPair) handshake(after time.Duration) {
	p.at = p.at.Add(after)
	p.last = p.at
}

func TestRelayPlaceholderStaysUntilAPong(t *testing.T) {
	p := newRelayPair(t)
	p.handshake(100 * time.Millisecond)
	p.at = p.at.Add(1400 * time.Millisecond)
	p.record(1)
	p.is(p.relay)
	if rs := p.w.Learned(p.snap); len(rs) != 1 || rs[0].ID != p.id || !slices.Equal(rs[0].Addrs, p.direct) {
		t.Fatalf("a record for a relayed pair asks for %+v", rs)
	}
	if rs := p.w.Learned(p.snap); len(rs) != 0 {
		t.Fatalf("the direct retry is asked for twice: %+v", rs)
	}
	if rs := p.w.Relayed(p.snap); len(rs) != 1 || rs[0].ID != p.id || !slices.Equal(rs[0].Addrs, p.direct) {
		t.Fatalf("relayed %+v", rs)
	}
	for range 15 {
		p.tick(10 * time.Second)
	}
	p.is(p.relay)
	p.record(2)
	if rs := p.w.Learned(p.snap); len(rs) != 0 {
		t.Fatalf("a record with the same addresses asks for a direct retry: %+v", rs)
	}
	p.direct[0] = ap("10.8.0.3:51820")
	p.record(3)
	p.is(p.relay)
	if rs := p.w.Learned(p.snap); len(rs) != 1 || !slices.Equal(rs[0].Addrs, p.direct) {
		t.Fatalf("new addresses of a relayed pair ask for %+v", rs)
	}
	p.w.Direct(p.snap, p.id, p.direct[1])
	p.is(p.direct[1].String())
	p.record(4)
	if rs := p.w.Learned(p.snap); len(rs) != 0 {
		t.Fatalf("a record for a direct pair asks for a direct retry: %+v", rs)
	}
}

func TestHandshakeBeforeANewTargetIsNotItsSession(t *testing.T) {
	p := newRelayPair(t)
	p.handshake(100 * time.Millisecond)
	p.at = p.at.Add(1400 * time.Millisecond)
	p.record(1)
	p.w.Direct(p.snap, p.id, p.direct[0])
	p.is(p.direct[0].String())
	p.tick(time.Second)
	p.is(p.direct[0].String())
	p.tick(10 * time.Second)
	p.is(p.direct[1].String())
}

func TestHandshakeAfterANewTargetIsItsSession(t *testing.T) {
	p := newRelayPair(t)
	p.handshake(100 * time.Millisecond)
	p.at = p.at.Add(1400 * time.Millisecond)
	p.record(1)
	p.w.Direct(p.snap, p.id, p.direct[0])
	p.handshake(time.Millisecond)
	for range 15 {
		p.tick(10 * time.Second)
	}
	p.is(p.direct[0].String())
}

func TestLaterHandshakeCountsWhateverTheWallClock(t *testing.T) {
	p := newRelayPair(t)
	p.record(1)
	p.w.Direct(p.snap, p.id, p.direct[0])
	p.tick(time.Second)
	p.last = p.at.Add(-time.Hour)
	for range 15 {
		p.tick(10 * time.Second)
	}
	p.is(p.direct[0].String())
}

func TestRotateSkipsUnroutable(t *testing.T) {
	self, peer := newNode(t, 1), newNode(t, 2)
	seq, err := OpenSeq(filepath.Join(t.TempDir(), "seq"))
	if err != nil {
		t.Fatal(err)
	}
	v6, gone, v4 := "[2001:db8::1]:1", "[2001:db8::2]:2", "203.0.113.3:3"
	r1 := ap("192.0.2.1:26662")
	an := &fakeAnchor{answer: []*endpoint.Record{peer.record(t, 1, chain, v6, gone, v4)}}
	at := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	var book Book
	s := &sets{got: map[[32]byte][]string{}}
	routes := map[netip.AddrPort]bool{ap(v4): true, r1: true}
	asked := 0
	w := New(Config{ChainID: chain, Key: &self.key, Timeout: time.Second, MaxTargets: 16, Switch: 5 * time.Second, Session: 200 * time.Second,
		Now: func() time.Time { return at }, Anchors: []Anchor{an}, Relays: []netip.AddrPort{r1}, Seq: seq, Book: &book, Set: s.set,
		Routable: func(a netip.AddrPort) bool { asked++; return routes[a] }, Log: slog.New(slog.DiscardHandler), Policy: Policy{Network: network}})
	pp := peer.peer(t)
	snap := &Snapshot{Self: self.pub, Height: 5, Hash: [32]byte{5}, Port: 51820, Peers: []Peer{pp}}
	round := func() {
		t.Helper()
		if err := w.Round(context.Background(), snap, &Local{}); err != nil {
			t.Fatal(err)
		}
	}
	is := func(want string) {
		t.Helper()
		if got, _ := book.Endpoint(&peer.wg); got != want {
			t.Fatalf("endpoint %q, want %q", got, want)
		}
	}
	var last time.Time
	tick := func() {
		t.Helper()
		at = at.Add(time.Second)
		w.Rotate(snap, []Stat{{WireGuard: peer.wg, Last: last}})
	}
	round()
	is(v6)
	tick()
	is(v4)
	if asked != 3 {
		t.Fatalf("%d route lookups, want one per address", asked)
	}
	tick()
	is(v4)
	if asked != 3 {
		t.Fatalf("%d route lookups, want them kept for the round", asked)
	}
	routes = map[netip.AddrPort]bool{}
	round()
	tick()
	tick()
	is(v4)
	routes = map[netip.AddrPort]bool{ap(v6): true}
	round()
	tick()
	is(v6)
	last = at
	tick()
	routes = map[netip.AddrPort]bool{r1: true}
	round()
	tick()
	is(v6)
}

func TestRotateAfterRecreationAndIdle(t *testing.T) {
	self, peer := newNode(t, 1), newNode(t, 2)
	seq, err := OpenSeq(filepath.Join(t.TempDir(), "seq"))
	if err != nil {
		t.Fatal(err)
	}
	a, b := "203.0.113.1:1", "203.0.113.2:2"
	an := &fakeAnchor{answer: []*endpoint.Record{peer.record(t, 1, chain, a, b)}}
	at := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	var book Book
	s := &sets{got: map[[32]byte][]string{}}
	w := New(Config{ChainID: chain, Key: &self.key, Timeout: time.Second, MaxTargets: 16, Switch: 5 * time.Second, Session: 200 * time.Second,
		Now: func() time.Time { return at }, Anchors: []Anchor{an}, Seq: seq, Book: &book, Set: s.set,
		Routable: func(netip.AddrPort) bool { return true }, Log: slog.New(slog.DiscardHandler), Policy: Policy{Network: network}})
	snap := &Snapshot{Self: self.pub, Height: 5, Hash: [32]byte{5}, Port: 51820, Peers: []Peer{peer.peer(t)}}
	if err := w.Round(context.Background(), snap, &Local{}); err != nil {
		t.Fatal(err)
	}
	is := func(want string) {
		t.Helper()
		if got, _ := book.Endpoint(&peer.wg); got != want {
			t.Fatalf("endpoint %q, want %q", got, want)
		}
	}
	tx := uint64(1 << 20)
	tick := func(after time.Duration, sent uint64) {
		t.Helper()
		at = at.Add(after)
		tx += sent
		w.Rotate(snap, []Stat{{WireGuard: peer.wg, Tx: tx}})
	}
	tick(time.Second, 148)
	is(a)
	tx = 0
	tick(5*time.Second, 0)
	tick(2*time.Second, 0)
	is(a)
	for range 5 {
		tick(5*time.Second, 0)
	}
	tick(5*time.Second, 148)
	is(a)
	tick(3*time.Second, 148)
	is(a)
	tick(time.Second, 148)
	is(b)
}

func TestRotateKeepsTheKnownAddressFirst(t *testing.T) {
	self, peer := newNode(t, 1), newNode(t, 2)
	known, a, b := "198.51.100.7:51820", "203.0.113.1:1", "203.0.113.2:2"
	an := &fakeAnchor{}
	at := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	var book Book
	s := &sets{got: map[[32]byte][]string{}}
	w := New(Config{ChainID: chain, Key: &self.key, Timeout: time.Second, MaxTargets: 16, Switch: 5 * time.Second, Session: 200 * time.Second,
		Now: func() time.Time { return at }, Anchors: []Anchor{an}, Book: &book, Set: s.set,
		Routable: func(netip.AddrPort) bool { return true }, Log: slog.New(slog.DiscardHandler), Policy: Policy{Network: network}})
	pp := peer.peer(t)
	pp.Known = ap(known)
	snap := &Snapshot{Self: self.pub, Height: 5, Hash: [32]byte{5}, Port: 51820, Peers: []Peer{pp}}
	round := func() {
		t.Helper()
		w.Round(context.Background(), snap, &Local{})
	}
	is := func(want string) {
		t.Helper()
		if got, _ := book.Endpoint(&peer.wg); got != want {
			t.Fatalf("endpoint %q, want %q", got, want)
		}
	}
	var tx uint64
	var last time.Time
	tick := func(after time.Duration, sent bool) {
		t.Helper()
		at = at.Add(after)
		if sent {
			tx += 148
		}
		w.Rotate(snap, []Stat{{WireGuard: peer.wg, Last: last, Tx: tx}})
	}
	round()
	is(known)
	tick(time.Second, true)
	last = at
	tick(time.Second, true)
	an.answer = []*endpoint.Record{peer.record(t, 1, chain, a, known, b)}
	round()
	is(known)
	tick(time.Second, true)
	is(known)
	last = at.Add(-time.Hour)
	tick(time.Second, true)
	at = at.Add(201 * time.Second)
	tick(time.Second, true)
	tick(5*time.Second, true)
	is(a)
	tick(time.Second, true)
	tick(5*time.Second, true)
	is(b)
	tick(time.Second, true)
	tick(5*time.Second, true)
	is(known)
	if n := len(s.got[peer.wg]); n != 4 {
		t.Fatalf("set calls %v", s.got[peer.wg])
	}
}

func TestRotateStopsAfterAFullCircle(t *testing.T) {
	self, peer := newNode(t, 1), newNode(t, 2)
	known, a, b := "198.51.100.7:51820", "203.0.113.1:1", "203.0.113.2:2"
	an := &fakeAnchor{answer: []*endpoint.Record{peer.record(t, 1, chain, a)}}
	at := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	var book Book
	s := &sets{got: map[[32]byte][]string{}}
	w := New(Config{ChainID: chain, Key: &self.key, Timeout: time.Second, MaxTargets: 16, Switch: 5 * time.Second, Session: 200 * time.Second, Hold: 10 * time.Minute,
		Now: func() time.Time { return at }, Anchors: []Anchor{an}, Book: &book, Set: s.set,
		Routable: func(netip.AddrPort) bool { return true }, Log: slog.New(slog.DiscardHandler), Policy: Policy{Network: network}})
	pp := peer.peer(t)
	pp.Known = ap(known)
	snap := &Snapshot{Self: self.pub, Height: 5, Hash: [32]byte{5}, Port: 51820, Peers: []Peer{pp}}
	round := func() {
		t.Helper()
		w.Round(context.Background(), snap, &Local{})
	}
	is := func(want string) {
		t.Helper()
		if got, _ := book.Endpoint(&peer.wg); got != want {
			t.Fatalf("endpoint %q, want %q", got, want)
		}
	}
	var tx uint64
	var last time.Time
	tick := func(after time.Duration) {
		t.Helper()
		at = at.Add(after)
		tx += 148
		w.Rotate(snap, []Stat{{WireGuard: peer.wg, Last: last, Tx: tx}})
	}
	dead := func() {
		t.Helper()
		tick(time.Second)
		tick(5 * time.Second)
	}
	round()
	is(known)
	dead()
	is(a)
	dead()
	is(known)
	dead()
	dead()
	is(known)
	an.answer = []*endpoint.Record{peer.record(t, 2, chain, a)}
	round()
	dead()
	is(known)
	last = at
	tick(time.Second)
	at = at.Add(201 * time.Second)
	dead()
	is(a)
	dead()
	is(known)
	dead()
	is(known)
	w.Unpark()
	tick(time.Second)
	is(known)
	tick(5 * time.Second)
	is(a)
	dead()
	is(known)
	tick(5 * time.Second)
	tick(5 * time.Second)
	is(known)
	an.answer = []*endpoint.Record{peer.record(t, 3, chain, b)}
	round()
	is(known)
	tick(time.Second)
	is(known)
	tick(5 * time.Second)
	is(b)
	dead()
	is(known)
	dead()
	is(known)
	for range 118 {
		tick(5 * time.Second)
	}
	is(known)
	tick(5 * time.Second)
	is(known)
	tick(5 * time.Second)
	is(b)
}

func TestNewerRecordKeepsTheSessionClock(t *testing.T) {
	p := newRelayPair(t)
	p.record(1)
	p.w.Direct(p.snap, p.id, p.direct[0])
	p.handshake(time.Millisecond)
	for range 15 {
		p.tick(10 * time.Second)
	}
	p.record(2)
	p.is(p.direct[0].String())
	for range 7 {
		p.tick(10 * time.Second)
	}
	p.is(p.direct[1].String())
}

func TestLearnedListsOnlyPairsWithNewAddresses(t *testing.T) {
	p := newRelayPair(t)
	other := newNode(t, 3)
	op := other.peer(t)
	p.snap.Peers = append(p.snap.Peers, op)
	p.round()
	p.an.answer = []*endpoint.Record{p.peer.record(t, 1, chain, p.direct[0].String()), other.record(t, 1, chain, "203.0.113.77:1")}
	p.round()
	if rs := p.w.Learned(p.snap); len(rs) != 2 {
		t.Fatalf("learned %+v", rs)
	}
	p.an.answer = []*endpoint.Record{other.record(t, 2, chain, "203.0.113.78:1")}
	p.round()
	if rs := p.w.Learned(p.snap); len(rs) != 1 || rs[0].ID != op.ID || !slices.Equal(rs[0].Addrs, []netip.AddrPort{ap("203.0.113.78:1")}) {
		t.Fatalf("learned %+v, want only the pair with new addresses", rs)
	}
	if rs := p.w.Relayed(p.snap); len(rs) != 2 {
		t.Fatalf("relayed %+v", rs)
	}
}

func TestDeadRelayLeftOnTheFirstTickAfterARecord(t *testing.T) {
	p := newRelayPair(t)
	for range 3 {
		p.tick(10 * time.Second)
	}
	p.record(1)
	p.is(p.relay)
	p.tick(10 * time.Second)
	p.is(p.direct[0].String())
}

func TestRemovedRelayIsLeftOnTheDeviceAtOnce(t *testing.T) {
	p := newRelayPair(t)
	p.tick(10 * time.Second)
	r2, r3, r4, r5 := ap("192.0.2.2:26662"), ap("192.0.2.3:26662"), ap("192.0.2.4:26662"), ap("192.0.2.5:26662")
	p.w.SetRelays([]netip.AddrPort{r2})
	p.tick(time.Second)
	p.is(relay.Target(r2, &p.id))
	p.w.SetRelays([]netip.AddrPort{r3})
	p.w.Relayed(p.snap)
	p.is(relay.Target(r3, &p.id))
	p.w.SetRelays([]netip.AddrPort{r4})
	p.w.Direct(p.snap, p.id, p.direct[0])
	p.is(relay.Target(r4, &p.id))
	p.w.SetRelays([]netip.AddrPort{r5})
	var during string
	p.an.onQuery = func() { during, _ = p.book.Endpoint(&p.peer.wg) }
	p.round()
	if want := relay.Target(r5, &p.id); during != want {
		t.Fatalf("endpoint during the round's query %q, want %q", during, want)
	}
}

func TestPhoneStartKeepsTheWorkingKnownAddress(t *testing.T) {
	for _, answered := range []bool{true, false} {
		self, peer := newNode(t, 1), newNode(t, 2)
		seq, err := OpenSeq(filepath.Join(t.TempDir(), "seq"))
		if err != nil {
			t.Fatal(err)
		}
		at := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
		an, book := &fakeAnchor{}, &Book{}
		known, other := ap("198.51.100.7:51820"), ap("198.51.100.8:51820")
		s := &sets{got: map[[32]byte][]string{}}
		w := New(Config{ChainID: chain, Key: &self.key, Timeout: time.Second, MaxTargets: 1, Switch: 10 * time.Second, Session: 200 * time.Second, Hold: 10 * time.Minute,
			Now: func() time.Time { return at }, Anchors: []Anchor{an}, Seq: seq, Book: book, Set: s.set,
			Log: slog.New(slog.DiscardHandler), Policy: Policy{Public: true, Network: network}})
		pp := peer.peer(t)
		pp.Known = known
		snap := &Snapshot{Self: self.pub, Height: 5, Hash: [32]byte{5}, Peers: []Peer{pp}}
		handshake := at
		at = at.Add(1500 * time.Millisecond)
		rec := []*endpoint.Record{peer.record(t, 1, chain, known.String(), other.String())}
		if answered {
			an.answer = rec
		}
		if err := w.Round(context.Background(), snap, &Local{}); err != nil {
			t.Fatal(err)
		}
		an.answer = rec
		var tx uint64
		for i := range 12 {
			if i == 3 {
				if err := w.Round(context.Background(), snap, &Local{}); err != nil {
					t.Fatal(err)
				}
			}
			tx += 148
			w.Rotate(snap, []Stat{{WireGuard: peer.wg, Last: handshake, Tx: tx}})
			if got, _ := book.Endpoint(&peer.wg); got != known.String() {
				t.Fatalf("answered %v, tick %d (%v after the handshake): endpoint %q, the working %q was left", answered, i, at.Sub(handshake), got, known)
			}
			at = at.Add(2 * time.Second)
		}
	}
}

func TestHandshakeBeforeARelayChangeIsNotTheNewRelays(t *testing.T) {
	p := newRelayPair(t)
	p.record(1)
	p.w.Learned(p.snap)
	p.tick(10 * time.Second)
	r2 := ap("192.0.2.2:26662")
	p.w.SetRelays([]netip.AddrPort{r2})
	p.tick(time.Second)
	p.is(relay.Target(r2, &p.id))
	p.last = p.at.Add(-500 * time.Millisecond)
	p.tick(time.Second)
	p.tick(10 * time.Second)
	p.is(p.direct[0].String())
}

func TestRepublishOnlyANewSetRefusedWithinThePublishGap(t *testing.T) {
	type step struct {
		after  time.Duration
		addr   string
		refuse [2]bool
		want   time.Duration
	}
	all := [2]bool{true, true}
	for _, c := range []struct {
		name  string
		steps []step
	}{
		{name: "a new set refused by every anchor within the gap waits for the rest of the gap", steps: []step{
			{addr: "198.51.100.1:1"},
			{after: 3 * time.Second, addr: "198.51.100.2:1", refuse: all, want: 7 * time.Second},
		}},
		{name: "the set the anchors took is not repeated", steps: []step{
			{addr: "198.51.100.1:1"},
			{after: 3 * time.Second, addr: "198.51.100.1:1", refuse: all},
		}},
		{name: "one anchor taking the record is enough and moves the gap", steps: []step{
			{addr: "198.51.100.1:1"},
			{after: 3 * time.Second, addr: "198.51.100.2:1", refuse: [2]bool{true, false}},
			{after: 2 * time.Second, addr: "198.51.100.2:1", refuse: all},
			{after: 2 * time.Second, addr: "198.51.100.3:1", refuse: all, want: 6 * time.Second},
		}},
		{name: "a refusal after the gap is not repeated", steps: []step{
			{addr: "198.51.100.1:1"},
			{after: 10 * time.Second, addr: "198.51.100.2:1", refuse: all},
			{after: 2 * time.Second, addr: "198.51.100.3:1", refuse: all},
		}},
		{name: "nothing is repeated before a record was taken", steps: []step{
			{addr: "198.51.100.1:1", refuse: all},
			{after: time.Second, addr: "198.51.100.2:1", refuse: all},
		}},
		{name: "a refusal does not move the gap", steps: []step{
			{addr: "198.51.100.1:1"},
			{after: 3 * time.Second, addr: "198.51.100.2:1", refuse: all, want: 7 * time.Second},
			{after: 3 * time.Second, addr: "198.51.100.3:1", refuse: all, want: 4 * time.Second},
		}},
	} {
		self := newNode(t, 1)
		seq, err := OpenSeq(filepath.Join(t.TempDir(), "seq"))
		if err != nil {
			t.Fatal(err)
		}
		at := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
		a, b := &fakeAnchor{}, &fakeAnchor{}
		w := New(Config{ChainID: chain, Key: &self.key, Timeout: time.Second, MaxTargets: 1, PublishGap: 10 * time.Second, Now: func() time.Time { return at },
			Anchors: []Anchor{a, b}, Seq: seq, Book: &Book{}, Set: (&sets{got: map[[32]byte][]string{}}).set, Log: slog.New(slog.DiscardHandler), Policy: Policy{Network: network}})
		snap := &Snapshot{Self: self.pub, Height: 5, Hash: [32]byte{5}, Port: 1}
		for i, s := range c.steps {
			at = at.Add(s.after)
			for j, f := range []*fakeAnchor{a, b} {
				f.err = nil
				if s.refuse[j] {
					f.err = errors.New("429 Too Many Requests")
				}
			}
			if err := w.Round(context.Background(), snap, &Local{Reflexive: ap(s.addr)}); err != nil {
				t.Fatal(err)
			}
			if got := w.Republish(); got != s.want {
				t.Fatalf("%s: round %d asks for a repeat in %v, want %v", c.name, i, got, s.want)
			}
		}
	}
}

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
	"sync"
	"testing"
	"time"

	"github.com/crn4/writ/endpoint"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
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
	got := p.Candidates(51820, ifcs)
	want := []netip.AddrPort{ap("198.51.100.7:4000"), ap("192.168.1.10:51820"), ap("[2001:db8::10]:51820")}
	if !slices.Equal(got, want) {
		t.Fatalf("candidates %v, want %v", got, want)
	}
	p.Discover = false
	if got := p.Candidates(51820, ifcs); !slices.Equal(got, want[:1]) {
		t.Fatalf("without discovery %v", got)
	}
	var many []netip.Addr
	for i := range 20 {
		many = append(many, netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)}))
	}
	p.Discover, p.Advertise = true, nil
	if got := p.Candidates(1, []Interface{{Name: "en0", Up: true, Addrs: many}}); len(got) != endpoint.MaxAddrs {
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
	f.mu.Lock()
	defer f.mu.Unlock()
	f.queries = append(f.queries, b)
	if f.raw != nil {
		return f.raw, f.err
	}
	return endpoint.AppendAnswer(nil, f.answer), f.err
}

type sets struct {
	mu  sync.Mutex
	got map[[32]byte][]netip.AddrPort
}

func (s *sets) set(k *[32]byte, a netip.AddrPort) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.got[*k] = append(s.got[*k], a)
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
	s := &sets{got: map[[32]byte][]netip.AddrPort{}}
	w := New(Config{ChainID: chain, Key: &self.key, Timeout: time.Second, MaxTargets: 16, Anchors: []Anchor{good, honest, evil, unusable, oversize}, Seq: seq, Book: &book, Set: s.set,
		Log: slog.New(slog.DiscardHandler), Policy: Policy{Network: network, Advertise: []netip.AddrPort{ap("198.51.100.1:51820")}}})
	snap := &Snapshot{Self: self.pub, Height: 5, Hash: [32]byte{5}, Port: 51820, Peers: []Peer{peer.peer(t), other.peer(t)}}
	if err := w.Round(context.Background(), snap, nil); err != nil {
		t.Fatal(err)
	}
	if a, ok := book.Endpoint(&peer.wg); !ok || a != ap("203.0.113.2:51820") {
		t.Fatalf("peer endpoint %v %v, want the first usable address of its highest valid record", a, ok)
	}
	if a, ok := book.Endpoint(&other.wg); !ok || a != ap("203.0.113.31:1") {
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
	if err := w.Round(context.Background(), snap, nil); err != nil {
		t.Fatal(err)
	}
	if a, _ := book.Endpoint(&peer.wg); a != ap("203.0.113.2:51820") || len(s.got[peer.wg]) != 1 {
		t.Fatalf("an older record replaced the endpoint: %v, sets %v", a, s.got[peer.wg])
	}
	good.answer = []*endpoint.Record{peer.record(t, 6, chain, "203.0.113.6:1")}
	if err := w.Round(context.Background(), snap, nil); err != nil {
		t.Fatal(err)
	}
	if a, _ := book.Endpoint(&peer.wg); a != ap("203.0.113.6:1") || len(s.got[peer.wg]) != 2 {
		t.Fatalf("a newer record was not used: %v, sets %v", a, s.got[peer.wg])
	}
	snap.Peers = snap.Peers[:1]
	if err := w.Round(context.Background(), snap, nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := book.Endpoint(&other.wg); ok {
		t.Fatal("a node that is no longer a peer kept its endpoint")
	}
	snap.Peers = append(snap.Peers, other.peer(t))
	good.answer = []*endpoint.Record{other.record(t, 2, chain, "203.0.113.32:1")}
	if err := w.Round(context.Background(), snap, nil); err != nil {
		t.Fatal(err)
	}
	if a, _ := book.Endpoint(&other.wg); a != ap("203.0.113.32:1") {
		t.Fatalf("a returning peer is judged by records from before it left: %v", a)
	}
}

func TestRoundWithoutHead(t *testing.T) {
	w := New(Config{})
	if err := w.Round(context.Background(), &Snapshot{}, nil); !errors.Is(err, ErrNoHead) {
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
	s := &sets{got: map[[32]byte][]netip.AddrPort{}}
	w := New(Config{ChainID: chain, Key: &self.key, Timeout: 200 * time.Millisecond, MaxTargets: 1, Anchors: []Anchor{silent, good}, Seq: seq,
		Book: &book, Set: s.set, Log: slog.New(slog.DiscardHandler), Policy: Policy{Network: network, Advertise: []netip.AddrPort{ap("198.51.100.1:1")}}})
	peers := []Peer{p1.peer(t), p2.peer(t)}
	slices.SortFunc(peers, func(a, b Peer) int { return bytes.Compare(a.ID[:], b.ID[:]) })
	snap := &Snapshot{Self: self.pub, Height: 5, Hash: [32]byte{5}, Port: 1, Peers: peers}
	var asked []op.KeyID
	for range 2 {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		err := w.Round(ctx, snap, nil)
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
		Book: &Book{}, Set: (&sets{got: map[[32]byte][]netip.AddrPort{}}).set, Log: slog.New(slog.DiscardHandler)})
	if err := w.Round(context.Background(), &Snapshot{Self: self.pub, Height: 1, Peers: []Peer{peer.peer(t)}}, nil); !errors.Is(err, ErrNoAnswer) {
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
	h := NewHTTP(srv.URL, 64)
	if err := h.Publish(context.Background(), []byte{1}); err == nil {
		t.Fatal("a refused publish succeeded")
	}
	if _, err := h.Query(context.Background(), []byte{1}); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("an oversize answer: %v", err)
	}
	if b, err := NewHTTP(srv.URL, 65).Query(context.Background(), []byte{1}); err != nil || len(b) != 65 {
		t.Fatalf("an answer at the limit: %d %v", len(b), err)
	}
}

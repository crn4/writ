package anchor

import (
	"bytes"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cometbft/cometbft/types"

	"github.com/crn4/writ/endpoint"
	"github.com/crn4/writ/nodes"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
)

type fakeHeads map[int64]*types.BlockMeta

func (f fakeHeads) Height() int64 {
	var top int64
	for h := range f {
		top = max(top, h)
	}
	return top
}

func (f fakeHeads) LoadBlockMeta(h int64) *types.BlockMeta { return f[h] }

type countedHeads struct {
	fakeHeads
	loads int
}

func (c *countedHeads) LoadBlockMeta(h int64) *types.BlockMeta {
	c.loads++
	return c.fakeHeads[h]
}

func parsed(t testing.TB, k op.PubKey) *sig.PublicKey {
	p, err := sig.ParsePublicKey(k.Alg, k.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return &p
}

func meta(h int64, at int64) *types.BlockMeta {
	return &types.BlockMeta{BlockID: types.BlockID{Hash: bytes.Repeat([]byte{byte(h)}, 32)}, Header: types.Header{Height: h, Time: time.Unix(at, 0)}}
}

type peerNet struct {
	*testNet
	e             *endpoints
	srv, cli, far sig.PrivateKey
	clock         time.Time
	top           int64
	heads         fakeHeads
	admin         sig.PrivateKey
	counter       uint64
}

func (p *peerNet) adminOp(kind op.Kind, body func(*op.Body), keys ...*sig.PrivateKey) []byte {
	p.counter++
	o := op.Op{ChainID: []byte(chainID), NotAfter: p.time + params.Day, Author: pub(&p.admin).ID(), HasEra: true, Era: op.EraRef{Counter: 1},
		Counter: p.counter, Kind: kind}
	body(&o.Body)
	return p.sign(&o, append([]*sig.PrivateKey{&p.admin}, keys...)...)
}

func mustPath(t testing.TB, s ...string) op.Path {
	p, err := op.NewPath(s...)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func newPeerNet(t testing.TB) *peerNet {
	p := &peerNet{testNet: newNet(t, 1), admin: key(t, "admin"), srv: key(t, "srv"), cli: key(t, "cli"), far: key(t, "far")}
	a, _ := op.NewArea(op.AreaItem{Path: mustPath(t, "t1"), Subtree: true})
	caps, _ := op.NewCaps(op.Cap{Action: op.ActEnroll, Area: a}, op.Cap{Action: op.ActRule, Area: a}, op.Cap{Action: op.ActPool, Area: a}, op.Cap{Action: op.ActEnrollOwn, Area: a})
	g := op.Op{ChainID: []byte(chainID), Counter: 1, NotAfter: p.time + params.Day, Kind: op.KindGrant}
	g.Body.Grant = op.Grant{Subject: pub(&p.admin), Label: []byte("admin"), Caps: caps, NodeLimit: 8, DeviceLimit: 5, FactLimit: 30,
		Term: start + 30*params.Day}
	txs := [][]byte{p.sign(&g, &p.admin)}
	for i, n := range []*sig.PrivateKey{&p.srv, &p.cli, &p.far} {
		name := []string{"srv", "cli", "far"}[i]
		tags, _ := op.NewPaths(mustPath(t, "t1", name))
		txs = append(txs, p.adminOp(op.KindEnroll, func(b *op.Body) {
			b.Enroll = op.Enroll{Node: pub(n), WireGuard: [32]byte{byte(i + 1)}, Owner: op.Owner{Area: mustPath(t, "t1")}, Name: []byte(name), Tags: tags}
		}, n))
	}
	ports, _ := op.NewPortRanges(op.PortRange{Proto: op.ProtoTCP, Low: 22, High: 22})
	prefixes, _ := op.NewPrefixes()
	txs = append(txs, p.adminOp(op.KindAssert, func(b *op.Body) {
		b.Assert = op.Assert{Fact: op.Fact{Kind: op.FactAllow, Source: op.Tag{Path: mustPath(t, "t1", "cli")}, Destination: op.Tag{Path: mustPath(t, "t1", "srv")},
			Ports: ports, Prefixes: prefixes}}
	}))
	for _, res := range p.block(txs...).TxResults {
		if res.Code != 0 {
			t.Fatalf("setup: %s", res.Log)
		}
	}
	p.top = 100
	p.heads = fakeHeads{p.top: meta(p.top, 10_000), 90: meta(90, 10_000-600), 80: meta(80, 10_000-601)}
	p.e = newEndpoints(chainID, DefaultEndpointConfig(), p.heads, &p.app.view)
	p.clock = time.Unix(1, 0)
	p.e.now = func() time.Time { return p.clock }
	p.e.start = p.clock
	return p
}

func (p *peerNet) record(k *sig.PrivateKey, seq uint64, height int64, addr string) []byte {
	r := endpoint.Record{Node: pub(k), Seq: seq, Height: uint64(height)}
	copy(r.HeaderHash[:], p.heads[height].BlockID.Hash)
	if err := r.SetAddrs([]netip.AddrPort{netip.MustParseAddrPort(addr)}); err != nil {
		p.t.Fatal(err)
	}
	if err := r.Sign(k, []byte(chainID), rand.Reader); err != nil {
		p.t.Fatal(err)
	}
	return r.Append(nil)
}

func (p *peerNet) query(k *sig.PrivateKey, height int64, targets ...*sig.PrivateKey) []byte {
	q := endpoint.Query{Node: pub(k), Height: uint64(height)}
	copy(q.HeaderHash[:], p.heads[height].BlockID.Hash)
	for _, t := range targets {
		q.Targets = append(q.Targets, pub(t).ID())
	}
	if err := q.Sign(k, []byte(chainID), rand.Reader); err != nil {
		p.t.Fatal(err)
	}
	return q.Append(nil)
}

func (p *peerNet) answer(k *sig.PrivateKey, targets ...*sig.PrivateKey) []string {
	p.t.Helper()
	p.clock = p.clock.Add(time.Minute)
	b, err := p.e.query(p.query(k, p.top, targets...))
	if err != nil {
		p.t.Fatal(err)
	}
	rs, err := endpoint.DecodeAnswer(b, len(targets))
	if err != nil {
		p.t.Fatal(err)
	}
	var out []string
	for i := range rs {
		if !rs[i].Verify(parsed(p.t, rs[i].Node), []byte(chainID), nil) {
			p.t.Fatal("an answer carries a record that does not verify")
		}
		out = append(out, rs[i].Addrs()[0].String())
	}
	return out
}

func TestEndpointsOnlyToPeers(t *testing.T) {
	p := newPeerNet(t)
	if err := p.e.publish(p.record(&p.srv, 1, p.top, "203.0.113.1:51820")); err != nil {
		t.Fatal(err)
	}
	if err := p.e.publish(p.record(&p.far, 1, p.top, "203.0.113.3:51820")); err != nil {
		t.Fatal(err)
	}
	stranger := key(t, "stranger")
	if got := p.answer(&p.cli, &p.srv, &p.far, &p.cli, &stranger, &p.srv); len(got) != 1 || got[0] != "203.0.113.1:51820" {
		t.Fatalf("the client got %v, want only the server", got)
	}
	if got := p.answer(&p.far, &p.srv); len(got) != 0 {
		t.Fatalf("a node without a flow got %v", got)
	}
	if got := p.answer(&p.srv, &p.cli); len(got) != 0 {
		t.Fatalf("a record that was never published: %v", got)
	}
	if err := p.e.publish(p.record(&p.cli, 1, 90, "203.0.113.2:51820")); err != nil {
		t.Fatal(err)
	}
	if got := p.answer(&p.srv, &p.cli); len(got) != 1 || got[0] != "203.0.113.2:51820" {
		t.Fatalf("the server got %v, want the client by the reverse flow", got)
	}
}

func TestEndpointsAnswerReadsTheHeadOnce(t *testing.T) {
	p := newPeerNet(t)
	if err := p.e.publish(p.record(&p.srv, 1, 90, "203.0.113.1:51820")); err != nil {
		t.Fatal(err)
	}
	c := &countedHeads{fakeHeads: p.heads}
	p.e.blocks = c
	if got := p.answer(&p.cli, &p.srv, &p.far); len(got) != 1 {
		t.Fatalf("got %v, want the server's record", got)
	}
	if c.loads != 3 {
		t.Fatalf("an answer read %d block metas, want 3: the query's block and the head, then the head once for the whole answer", c.loads)
	}
}

func TestEndpointsFollowState(t *testing.T) {
	p := newPeerNet(t)
	if err := p.e.publish(p.record(&p.srv, 1, p.top, "203.0.113.1:51820")); err != nil {
		t.Fatal(err)
	}
	if got := p.answer(&p.cli, &p.srv); len(got) != 1 {
		t.Fatalf("before the change: %v", got)
	}
	refs, err := op.NewFactRefs(op.FactRef{Author: pub(&p.admin).ID(), Counter: 4})
	if err != nil {
		t.Fatal(err)
	}
	before := p.app.view.Load()
	if res := p.block(p.adminOp(op.KindRetract, func(b *op.Body) { b.Retract = op.Retract{Facts: refs} })); res.TxResults[0].Code != 0 {
		t.Fatalf("retract: %s", res.TxResults[0].Log)
	}
	if got := p.answer(&p.cli, &p.srv); len(got) != 0 {
		t.Fatalf("served after the Allow was retracted: %v", got)
	}
	after := p.app.view.Load()
	p.block()
	id := pub(&p.srv).ID()
	node := func(d *directory) *nodes.Node {
		n, _ := d.Lookup(&id)
		return n
	}
	if again := p.app.view.Load(); again == after || node(again) != node(after) || node(after) == node(before) {
		t.Fatal("the directory is not rebuilt on a new table generation or not reused within one")
	}
}

func TestEndpointsAgeOut(t *testing.T) {
	p := newPeerNet(t)
	if err := p.e.publish(p.record(&p.srv, 1, p.top, "203.0.113.1:51820")); err != nil {
		t.Fatal(err)
	}
	p.top = 200
	p.heads[200] = meta(200, 10_000+601)
	if got := p.answer(&p.cli, &p.srv); len(got) != 0 {
		t.Fatalf("served a record older than the window: %v", got)
	}
}

func TestEndpointsWithoutView(t *testing.T) {
	var view atomic.Pointer[directory]
	e := newEndpoints(chainID, DefaultEndpointConfig(), fakeHeads{}, &view)
	if err := e.publish([]byte{0x80}); !errors.Is(err, ErrNoView) {
		t.Fatalf("publish: %v", err)
	}
	if _, err := e.query([]byte{0x80}); !errors.Is(err, ErrNoView) {
		t.Fatalf("query: %v", err)
	}
}

func TestEndpointsPublishRefuses(t *testing.T) {
	p := newPeerNet(t)
	stranger := key(t, "stranger")
	if err := p.e.publish(p.record(&p.srv, 5, p.top, "203.0.113.1:51820")); err != nil {
		t.Fatal(err)
	}
	foreign := endpoint.Record{Node: pub(&p.cli), Seq: 1, Height: uint64(p.top)}
	copy(foreign.HeaderHash[:], p.heads[p.top].BlockID.Hash)
	foreign.SetAddrs([]netip.AddrPort{netip.MustParseAddrPort("203.0.113.2:1")})
	foreign.Sign(&p.cli, []byte("writ-other"), rand.Reader)
	stolen, err := endpoint.DecodeRecord(p.record(&p.cli, 1, p.top, "203.0.113.2:1"))
	if err != nil {
		t.Fatal(err)
	}
	stolen.SetAddrs([]netip.AddrPort{netip.MustParseAddrPort("198.51.100.9:1")})
	wrongHash := endpoint.Record{Node: pub(&p.cli), Seq: 1, Height: uint64(p.top), HeaderHash: [32]byte{1}}
	wrongHash.SetAddrs([]netip.AddrPort{netip.MustParseAddrPort("203.0.113.2:1")})
	wrongHash.Sign(&p.cli, []byte(chainID), rand.Reader)
	p.clock = p.clock.Add(time.Hour)
	for name, c := range map[string]struct {
		b    []byte
		want error
	}{
		"malformed":    {[]byte{0x80}, endpoint.ErrWire},
		"not in force": {p.record(&stranger, 1, p.top, "203.0.113.4:1"), ErrNotInForce},
		"other chain":  {foreign.Append(nil), ErrSignature},
		"changed":      {stolen.Append(nil), ErrSignature},
		"too old":      {p.record(&p.cli, 1, 80, "203.0.113.2:1"), ErrStale},
		"wrong hash":   {wrongHash.Append(nil), ErrStale},
		"same seq":     {p.record(&p.srv, 5, p.top, "203.0.113.9:1"), ErrReplay},
		"lower seq":    {p.record(&p.srv, 4, p.top, "203.0.113.9:1"), ErrReplay},
	} {
		if err := p.e.publish(c.b); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	if err := p.e.publish(p.record(&p.srv, 6, p.top, "203.0.113.9:1")); err != nil {
		t.Fatalf("a later record: %v", err)
	}
	p.clock = p.clock.Add(time.Second)
	if err := p.e.publish(p.record(&p.srv, 7, p.top, "203.0.113.8:1")); !errors.Is(err, ErrRate) {
		t.Fatalf("a record within the interval: %v", err)
	}
	if got := p.answer(&p.cli, &p.srv); len(got) != 1 || got[0] != "203.0.113.9:1" {
		t.Fatalf("stored %v, want the latest accepted", got)
	}
}

func TestEndpointsQueryRefuses(t *testing.T) {
	p := newPeerNet(t)
	stranger := key(t, "stranger")
	many := endpoint.Query{Node: pub(&p.cli), Height: uint64(p.top)}
	copy(many.HeaderHash[:], p.heads[p.top].BlockID.Hash)
	for i := range p.e.cfg.MaxTargets + 1 {
		many.Targets = append(many.Targets, op.KeyID{1, byte(i >> 8), byte(i)})
	}
	if err := many.Sign(&p.cli, []byte(chainID), rand.Reader); err != nil {
		t.Fatal(err)
	}
	forged := p.query(&p.cli, p.top, &p.srv)
	forged[len(forged)-1] ^= 1
	for name, c := range map[string]struct {
		b    []byte
		want error
	}{
		"malformed":    {[]byte{0x80}, endpoint.ErrWire},
		"not in force": {p.query(&stranger, p.top, &p.srv), ErrNotInForce},
		"signature":    {forged, ErrSignature},
		"too old":      {p.query(&p.cli, 80, &p.srv), ErrStale},
		"too many":     {many.Append(nil), endpoint.ErrWire},
	} {
		if _, err := p.e.query(c.b); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	if _, err := p.e.query(p.query(&p.cli, p.top, &p.srv)); err != nil {
		t.Fatal(err)
	}
	if _, err := p.e.query(p.query(&p.cli, p.top, &p.srv)); !errors.Is(err, ErrRate) {
		t.Fatalf("a query within the interval: %v", err)
	}
}

func TestEndpointsHTTP(t *testing.T) {
	p := newPeerNet(t)
	m := http.NewServeMux()
	m.HandleFunc("POST /endpoint", func(w http.ResponseWriter, r *http.Request) { p.e.serve(w, r, false) })
	m.HandleFunc("POST /endpoints", func(w http.ResponseWriter, r *http.Request) { p.e.serve(w, r, true) })
	for _, c := range []struct {
		name string
		path string
		body []byte
		code int
	}{
		{"published", "/endpoint", p.record(&p.srv, 1, p.top, "203.0.113.1:51820"), http.StatusOK},
		{"oversize", "/endpoint", make([]byte, maxRecord+1), http.StatusBadRequest},
		{"malformed", "/endpoint", []byte{1}, http.StatusBadRequest},
		{"forbidden", "/endpoint", p.record(&p.srv, 1, 80, "203.0.113.1:51820"), http.StatusForbidden},
		{"query", "/endpoints", p.query(&p.cli, p.top, &p.srv), http.StatusOK},
		{"query rate", "/endpoints", p.query(&p.cli, p.top, &p.srv), http.StatusTooManyRequests},
	} {
		rec := httptest.NewRecorder()
		m.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, c.path, bytes.NewReader(c.body)))
		if rec.Code != c.code {
			t.Errorf("%s: %d, want %d", c.name, rec.Code, c.code)
		}
	}
}

func FuzzEndpoints(f *testing.F) {
	p := newPeerNet(f)
	f.Add(p.record(&p.srv, 1, p.top, "203.0.113.1:51820"), false)
	f.Add(p.query(&p.cli, p.top, &p.srv), true)
	f.Fuzz(func(t *testing.T, b []byte, query bool) {
		p.clock = p.clock.Add(time.Hour)
		if query {
			if res, err := p.e.query(b); err == nil {
				if _, err := endpoint.DecodeAnswer(res, p.e.cfg.MaxTargets); err != nil {
					t.Fatalf("an answer does not decode: %v", err)
				}
			}
		} else {
			p.e.publish(b)
		}
		for i := range p.e.slots {
			if r := p.e.slots[i].record; r != nil {
				rec, err := endpoint.DecodeRecord(r)
				if err != nil || !rec.Verify(parsed(t, rec.Node), []byte(chainID), nil) {
					t.Fatal("stored a record that does not verify")
				}
			}
		}
	})
}

func TestRecentByTheAnchorsClock(t *testing.T) {
	p := newPeerNet(t)
	window := time.Duration(p.e.cfg.MaxAgeSeconds) * time.Second
	hashOf := func(h int64) *[32]byte {
		var x [32]byte
		copy(x[:], p.heads[h].BlockID.Hash)
		return &x
	}
	p.e.moved(false)
	if !p.e.recent(100, hashOf(100)) {
		t.Fatal("the head is not recent")
	}
	p.clock = p.clock.Add(time.Hour)
	p.heads[101] = meta(101, 10_000+3600)
	p.e.moved(false)
	for _, c := range []struct {
		name   string
		after  time.Duration
		height int64
		want   bool
	}{
		{"the head replaced after an hour of silence, just now", 0, 100, true},
		{"within the window", window - time.Second, 100, true},
		{"past the window", window + time.Second, 100, false},
		{"replaced before the anchor started, by block times", 0, 90, false},
		{"the new head", window + time.Hour, 101, true},
	} {
		saved := p.clock
		p.clock = p.clock.Add(c.after)
		if got := p.e.recent(uint64(c.height), hashOf(c.height)); got != c.want {
			t.Fatalf("%s: recent %v", c.name, got)
		}
		p.clock = saved
	}
	p.clock = p.clock.Add(window + time.Second)
	p.heads[102] = meta(102, 10_000+7200)
	p.e.moved(false)
	if p.e.recent(100, hashOf(100)) {
		t.Fatal("a block replaced longer ago than the window, its record dropped, is recent")
	}
	if !p.e.recent(101, hashOf(101)) {
		t.Fatal("the block just replaced is not recent")
	}
	p.heads[103] = meta(103, 10_000+7300)
	p.e.moved(true)
	if p.e.recent(101, hashOf(101)) {
		t.Fatal("a block replaced while catching up counts as just replaced")
	}
}

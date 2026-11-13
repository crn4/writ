package anchor

import (
	"bytes"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/crn4/writ/delegation"
	"github.com/crn4/writ/endpoint"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

type poolNet struct {
	*peerNet
	pool, other  sig.PrivateKey
	member       sig.PrivateKey
	phone        sig.PrivateKey
	seq          uint64
	poolRef      op.FactRef
	otherPoolRef op.FactRef
}

func newPoolNet(t testing.TB) *poolNet {
	p := &poolNet{peerNet: newPeerNet(t), pool: key(t, "ci"), other: key(t, "lonely"), member: key(t, "member"), phone: key(t, "phone")}
	p.clock = p.heads[p.top].Header.Time
	phoneTags, _ := op.NewPaths(mustPath(t, "t1", "phone"))
	tags, _ := op.NewPaths(mustPath(t, "t1", "ci"))
	none, _ := op.NewPaths()
	ports, _ := op.NewPortRanges(op.PortRange{Proto: op.ProtoTCP, Low: 22, High: 22})
	prefixes, _ := op.NewPrefixes()
	txs := [][]byte{p.adminOp(op.KindPool, func(b *op.Body) {
		b.Pool = op.Pool{Key: pub(&p.pool), Tags: tags, Owner: mustPath(t, "t1"), MemberLimit: 1}
	}, &p.pool)}
	p.poolRef = op.FactRef{Author: pub(&p.admin).ID(), Counter: p.counter}
	txs = append(txs, p.adminOp(op.KindPool, func(b *op.Body) {
		b.Pool = op.Pool{Key: pub(&p.other), Tags: none, Owner: mustPath(t, "t1"), MemberLimit: 1}
	}, &p.other))
	p.otherPoolRef = op.FactRef{Author: pub(&p.admin).ID(), Counter: p.counter}
	txs = append(txs, p.adminOp(op.KindEnroll, func(b *op.Body) {
		b.Enroll = op.Enroll{Node: pub(&p.phone), WireGuard: [32]byte{7}, Owner: op.Owner{Personal: true, Subject: pub(&p.admin).ID()}, Name: []byte("phone"),
			Tags: phoneTags}
	}, &p.phone))
	for _, dst := range []string{"srv", "phone"} {
		txs = append(txs, p.adminOp(op.KindAssert, func(b *op.Body) {
			b.Assert = op.Assert{Fact: op.Fact{Kind: op.FactAllow, Source: op.Tag{Path: mustPath(t, "t1", "ci")}, Destination: op.Tag{Path: mustPath(t, "t1", dst)},
				Ports: ports, Prefixes: prefixes}}
		}))
	}
	res := p.block(txs...)
	if len(res.TxResults) != len(txs) {
		t.Fatalf("setup: %d of %d operations applied", len(res.TxResults), len(txs))
	}
	for _, res := range res.TxResults {
		if res.Code != 0 {
			t.Fatalf("setup: %s", res.Log)
		}
	}
	for i, k := range []*sig.PrivateKey{&p.srv, &p.cli, &p.far, &p.phone} {
		if err := p.e.publish(p.record(k, 1, p.top, []string{"203.0.113.1:51820", "203.0.113.2:51820", "203.0.113.3:51820", "203.0.113.4:51820"}[i])); err != nil {
			t.Fatal(err)
		}
	}
	return p
}

func (p *poolNet) delegation(pool *sig.PrivateKey, notAfter uint64, edit func(*delegation.Delegation)) delegation.Delegation {
	d := delegation.Delegation{ChainID: []byte(chainID), Pool: pub(pool), Member: pub(&p.member), WireGuard: [32]byte{9}, NotAfter: notAfter,
		TrustHeight: 1, Label: []byte("job")}
	if edit != nil {
		edit(&d)
	}
	if err := d.Sign(pool, rand.Reader); err != nil {
		p.t.Fatal(err)
	}
	return d
}

func (p *poolNet) headTime() uint64 { return uint64(p.heads[p.top].Header.Time.Unix()) }

func (p *poolNet) memberQuery(d delegation.Delegation, height int64, signer *sig.PrivateKey, targets ...*sig.PrivateKey) []byte {
	p.seq++
	q := endpoint.MemberQuery{Delegation: d, Seq: p.seq, Height: uint64(height)}
	copy(q.HeaderHash[:], p.heads[height].BlockID.Hash)
	for _, t := range targets {
		q.Targets = append(q.Targets, pub(t).ID())
	}
	if err := q.Sign(&p.member, []byte(chainID), rand.Reader); err != nil {
		p.t.Fatal(err)
	}
	if signer != &p.member {
		s, err := signer.Sign(rand.Reader, q.AppendMessage(nil, []byte(chainID)))
		if err != nil {
			p.t.Fatal(err)
		}
		q.Sig = s
	}
	return q.Append(nil)
}

func (p *poolNet) good() []byte {
	return p.memberQuery(p.delegation(&p.pool, p.headTime()+3600, nil), p.top, &p.member, &p.srv, &p.cli, &p.far, &p.phone)
}

func addrsOf(t testing.TB, b []byte, n int) []string {
	rs, err := endpoint.DecodeAnswer(b, n)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for i := range rs {
		out = append(out, rs[i].Addrs()[0].String())
	}
	return out
}

func TestMemberQueryOnlyLinked(t *testing.T) {
	p := newPoolNet(t)
	if id := pub(&p.phone).ID(); func() bool { n, ok := p.app.view.Load().Lookup(&id); return !ok || !n.Personal }() {
		t.Fatal("the personal device is not in the directory")
	}
	b, err := p.e.memberQuery(p.good())
	if err != nil {
		t.Fatal(err)
	}
	if got := addrsOf(t, b, 4); len(got) != 1 || got[0] != "203.0.113.1:51820" {
		t.Fatalf("the member got %v, want only the node its pool reaches, not the personal device a rule names", got)
	}
	lonely := p.memberQuery(p.delegation(&p.other, p.headTime()+3600, nil), p.top, &p.member, &p.srv, &p.cli, &p.far)
	if b, err := p.e.memberQuery(lonely); err != nil || len(addrsOf(t, b, 3)) != 0 {
		t.Fatalf("a pool without rules got %v %v", b, err)
	}
}

func TestMemberQueryRefuses(t *testing.T) {
	p := newPoolNet(t)
	at := p.headTime()
	forgedPool := p.delegation(&p.pool, at+3600, nil)
	forgedPool.Signature[0] ^= 1
	otherChain := p.delegation(&p.pool, at+3600, func(d *delegation.Delegation) { d.ChainID = []byte("writ-other") })
	stranger := key(t, "stranger")
	many := endpoint.MemberQuery{Delegation: p.delegation(&p.pool, at+3600, nil), Height: uint64(p.top)}
	for i := range p.e.cfg.MaxTargets + 1 {
		many.Targets = append(many.Targets, op.KeyID{1, byte(i >> 8), byte(i)})
	}
	if err := many.Sign(&p.member, []byte(chainID), rand.Reader); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		b    []byte
		want error
	}{
		"malformed":         {[]byte{0x80}, endpoint.ErrWire},
		"node query":        {p.query(&p.cli, p.top, &p.srv), endpoint.ErrWire},
		"too many targets":  {many.Append(nil), endpoint.ErrWire},
		"pool signature":    {p.memberQuery(forgedPool, p.top, &p.member, &p.srv), ErrSignature},
		"member signature":  {p.memberQuery(p.delegation(&p.pool, at+3600, nil), p.top, &stranger, &p.srv), ErrSignature},
		"signed by pool":    {p.memberQuery(p.delegation(&p.pool, at+3600, nil), p.top, &p.pool, &p.srv), ErrSignature},
		"other chain":       {p.memberQuery(otherChain, p.top, &p.member, &p.srv), ErrChain},
		"expired":           {p.memberQuery(p.delegation(&p.pool, at, nil), p.top, &p.member, &p.srv), ErrExpired},
		"longer than a day": {p.memberQuery(p.delegation(&p.pool, at+delegation.MaxLifetime+1, nil), p.top, &p.member, &p.srv), ErrExpired},
		"node as pool":      {p.memberQuery(p.delegation(&p.srv, at+3600, nil), p.top, &p.member, &p.srv), ErrNotPool},
		"unknown pool":      {p.memberQuery(p.delegation(&stranger, at+3600, nil), p.top, &p.member, &p.srv), ErrNotPool},
		"too old":           {p.memberQuery(p.delegation(&p.pool, at+3600, nil), 80, &p.member, &p.srv), ErrStale},
	} {
		if _, err := p.e.memberQuery(c.b); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	if _, err := p.e.memberQuery(p.memberQuery(p.delegation(&p.pool, at+delegation.MaxLifetime, nil), p.top, &p.member, &p.srv)); err != nil {
		t.Fatalf("a delegation of exactly a day: %v", err)
	}
	if res := p.block(p.adminOp(op.KindRetire, func(b *op.Body) { b.Retire = op.Retire{Node: p.poolRef} })); res.TxResults[0].Code != 0 {
		t.Fatalf("retire: %s", res.TxResults[0].Log)
	}
	if _, err := p.e.memberQuery(p.good()); !errors.Is(err, ErrNotPool) {
		t.Fatalf("a retired pool: %v", err)
	}
}

func TestMemberQueryPoolRate(t *testing.T) {
	p := newPoolNet(t)
	for i := range p.e.cfg.MemberPoolBurst {
		if _, err := p.e.memberQuery(p.good()); err != nil {
			t.Fatalf("query %d within the burst: %v", i, err)
		}
	}
	if _, err := p.e.memberQuery(p.good()); !errors.Is(err, ErrRate) {
		t.Fatalf("a query above the pool's burst: %v", err)
	}
	forged := p.good()
	forged[len(forged)-1] ^= 1
	p.clock = p.clock.Add(time.Duration(float64(time.Second) / p.e.cfg.MemberPoolRate))
	for range 3 {
		if _, err := p.e.memberQuery(forged); !errors.Is(err, ErrSignature) {
			t.Fatalf("a forged query: %v", err)
		}
	}
	if _, err := p.e.memberQuery(p.good()); err != nil {
		t.Fatalf("forged queries spent the pool's budget: %v", err)
	}
	lonely := p.memberQuery(p.delegation(&p.other, p.headTime()+3600, nil), p.top, &p.member, &p.srv)
	if _, err := p.e.memberQuery(lonely); err != nil {
		t.Fatalf("one pool's queries spent another's budget: %v", err)
	}
}

func TestMemberQueryReplay(t *testing.T) {
	p := newPoolNet(t)
	old := p.good()
	q := p.good()
	for i := range p.e.cfg.MemberPoolBurst - 1 {
		if _, err := p.e.memberQuery(q); i == 0 && err != nil || i > 0 && !errors.Is(err, ErrReplay) {
			t.Fatalf("query %d: %v", i, err)
		}
	}
	if _, err := p.e.memberQuery(old); !errors.Is(err, ErrReplay) {
		t.Fatalf("an older query: %v", err)
	}
	for i := range p.e.cfg.MemberPoolBurst - 1 {
		if _, err := p.e.memberQuery(p.good()); err != nil {
			t.Fatalf("replays spent the pool's budget: query %d: %v", i, err)
		}
	}
	other := key(t, "member 2")
	q2 := endpoint.MemberQuery{Delegation: p.delegation(&p.pool, p.headTime()+3600, func(d *delegation.Delegation) { d.Member = pub(&other) }), Seq: 1, Height: uint64(p.top)}
	copy(q2.HeaderHash[:], p.heads[p.top].BlockID.Hash)
	if err := q2.Sign(&other, []byte(chainID), rand.Reader); err != nil {
		t.Fatal(err)
	}
	p.clock = p.clock.Add(time.Second)
	if _, err := p.e.memberQuery(q2.Append(nil)); err != nil {
		t.Fatalf("another member's own sequence: %v", err)
	}
}

func TestMemberReplayBound(t *testing.T) {
	p := newPoolNet(t)
	p.e.cfg.MemberReplay = 2
	p.e.replays = map[op.KeyID]replay{}
	p.e.rememberLocked(&op.KeyID{1}, 5, 100, 50)
	p.e.rememberLocked(&op.KeyID{2}, 5, 60, 50)
	p.e.rememberLocked(&op.KeyID{3}, 5, 200, 50)
	if _, ok := p.e.replays[op.KeyID{2}]; ok || len(p.e.replays) != 2 {
		t.Fatalf("the soonest delegation was kept: %v", p.e.replays)
	}
	p.e.rememberLocked(&op.KeyID{4}, 5, 300, 150)
	if _, ok := p.e.replays[op.KeyID{1}]; ok || len(p.e.replays) != 2 || !p.e.replayedLocked(&op.KeyID{3}, 5) || p.e.replayedLocked(&op.KeyID{3}, 6) {
		t.Fatalf("an expired entry was kept: %v", p.e.replays)
	}
}

func TestMemberQueryHTTP(t *testing.T) {
	p := newPoolNet(t)
	m := http.NewServeMux()
	m.HandleFunc("POST /member-endpoints", p.e.serveMember)
	post := func(from string, body []byte) int {
		rec := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/member-endpoints", bytes.NewReader(body))
		r.RemoteAddr = from
		m.ServeHTTP(rec, r)
		return rec.Code
	}
	if c := post("198.51.100.1:1000", p.good()); c != http.StatusOK {
		t.Fatalf("a valid query: %d", c)
	}
	if c := post("198.51.100.2:1000", make([]byte, endpoint.MaxMemberQuery(p.e.cfg.MaxTargets)+1)); c != http.StatusBadRequest {
		t.Fatalf("an oversized body: %d", c)
	}
	if c := post("198.51.100.3:1000", p.memberQuery(p.delegation(&p.pool, p.headTime(), nil), p.top, &p.member, &p.srv)); c != http.StatusForbidden {
		t.Fatalf("an expired delegation: %d", c)
	}
	if c := post("bad", p.good()); c != http.StatusTooManyRequests {
		t.Fatalf("no source address: %d", c)
	}
	for i := range p.e.cfg.MemberSourceBurst - 1 {
		if c := post("[2001:db8:1:2::1]:1000", []byte{0x80}); c != http.StatusBadRequest {
			t.Fatalf("request %d within a source's burst: %d", i, c)
		}
	}
	if c := post("[2001:db8:1:ffff::9]:2000", p.good()); c == http.StatusTooManyRequests {
		t.Fatal("the source's burst was spent before its last request")
	}
	if c := post("[2001:db8:1:7::7]:3000", p.good()); c != http.StatusTooManyRequests {
		t.Fatalf("a request above the burst of its /48: %d", c)
	}
	if c := post("198.51.100.1:1001", p.good()); c != http.StatusOK {
		t.Fatalf("another source was limited: %d", c)
	}
}

func FuzzMemberQuery(f *testing.F) {
	p := newPoolNet(f)
	f.Add(p.good())
	f.Fuzz(func(t *testing.T, b []byte) {
		p.clock = p.clock.Add(time.Hour)
		res, err := p.e.memberQuery(b)
		if err != nil {
			return
		}
		rs, err := endpoint.DecodeAnswer(res, p.e.cfg.MaxTargets)
		if err != nil {
			t.Fatalf("an answer does not decode: %v", err)
		}
		for i := range rs {
			if rs[i].Node.ID() != pub(&p.srv).ID() {
				t.Fatal("answered a node the pool does not reach")
			}
		}
	})
}

func TestMemberDelegationByClockOnAQuietChain(t *testing.T) {
	p := newPoolNet(t)
	p.clock = p.clock.Add(48 * time.Hour)
	now := uint64(p.clock.Unix())
	if _, err := p.e.memberQuery(p.memberQuery(p.delegation(&p.pool, now+3600, nil), p.top, &p.member, &p.srv)); err != nil {
		t.Fatalf("a delegation current by the anchor's clock on a quiet chain: %v", err)
	}
	if _, err := p.e.memberQuery(p.memberQuery(p.delegation(&p.pool, p.headTime()+3600, nil), p.top, &p.member, &p.srv)); err != ErrExpired {
		t.Fatalf("a delegation that ended by the anchor's clock: %v", err)
	}
}

package member

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"testing"
	"time"

	"github.com/crn4/writ/access"
	"github.com/crn4/writ/agent/follow"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/state"
)

func tableDigest(tb *access.Table, s *state.State) [32]byte {
	h := sha256.New()
	put := func(v ...uint64) {
		var b [8]byte
		for _, x := range v {
			binary.BigEndian.PutUint64(b[:], x)
			h.Write(b[:])
		}
	}
	flag := func(ok bool) uint64 {
		if ok {
			return 1
		}
		return 0
	}
	put(tb.Time(), tb.ValidUntil())
	n := state.FID(s.Facts())
	var pools []state.FID
	for f := range n {
		if s.Fact(f).Kind == state.FactPool {
			pools = append(pools, f)
		}
	}
	for f := range n {
		put(uint64(f), flag(tb.InForce(f)))
		for _, p := range tb.Routes(f) {
			h.Write(p.Addr[:])
			put(uint64(p.Size), uint64(p.Bits))
		}
		rules := tb.Rules(f)
		for i := range rules {
			r := &rules[i]
			put(uint64(r.Allow), uint64(r.Dst), flag(tb.Gateway(r)))
			for _, src := range tb.Sources(r) {
				put(uint64(src), flag(tb.From(r, src)))
			}
			for _, p := range tb.Ports(r) {
				put(uint64(p.Proto), uint64(p.Low), uint64(p.High))
			}
			for _, p := range tb.Prefixes(r) {
				h.Write(p.Addr[:])
				put(uint64(p.Size), uint64(p.Bits))
			}
		}
		if s.Fact(f).Kind != state.FactNode {
			continue
		}
		for _, p := range pools {
			put(flag(tb.PoolLinked(p, f)))
		}
	}
	return [32]byte(h.Sum(nil))
}

func TestColdReplayTable(t *testing.T) {
	c := buildCold(t, 1200)
	s, err := c.g.State()
	if err != nil {
		t.Fatal(err)
	}
	ref := fold.NewReplica(s, fold.Ed25519P256{}, c.g.Time)
	linked := 0
	for _, b := range c.blocks {
		errs := make([]error, len(b.d.Txs))
		if _, err := ref.Replay(b.d.Txs, uint64(b.d.Header.Time.Unix()), errs); err != nil {
			t.Fatal(err)
		}
		for i, e := range errs {
			if e != nil {
				t.Fatalf("block %d, operation %d: %v", b.d.Header.Height, i, e)
			}
		}
		ref.Table()
	}
	top := uint64(c.topTime.Unix())
	if _, err := ref.Tick(top); err != nil {
		t.Fatal(err)
	}
	want := ref.Table()
	for f := range state.FID(s.Facts()) {
		if s.Fact(f).Kind == state.FactPool && want.PoolLinked(f, c.blocksNode(s)) {
			linked++
		}
	}
	if want.Time() != top || linked == 0 || len(want.Rules(c.blocksNode(s))) == 0 {
		t.Fatalf("reference table at %d, %d pools linked", want.Time(), linked)
	}
	digest := tableDigest(want, s)

	dir := t.TempDir()
	if err := ledger.Init(dir, &c.g); err != nil {
		t.Fatal(err)
	}
	l, err := ledger.Open(dir, fold.Ed25519P256{})
	if err != nil {
		t.Fatal(err)
	}
	src := &coldSource{c: c}
	now := func() time.Time { return c.topTime }
	if _, err := follow.New(l, src, []follow.Source{src}, now, coldTrust).Until(context.Background(), c.top.Height, time.Second, time.Millisecond); err != nil {
		t.Fatal(err)
	}
	warm, err := ledger.Open(dir, fold.Ed25519P256{})
	if err != nil {
		t.Fatal(err)
	}
	for name, l := range map[string]*ledger.Ledger{"followed": l, "reopened": warm} {
		if l.State().AppHash() != s.AppHash() {
			t.Fatalf("%s: another state", name)
		}
		tb := l.Chain().Table()
		if tb.Time() != top || tb.Time() != l.Time() {
			t.Fatalf("%s: table at %d, ledger at %d, want %d", name, tb.Time(), l.Time(), top)
		}
		if tableDigest(tb, l.State()) != digest {
			t.Fatalf("%s: the table differs from the one built after every block", name)
		}
	}
}

func (c *coldChainData) blocksNode(s *state.State) state.FID {
	kid, ok := s.KeyByID(c.node)
	if !ok || s.Key(kid).Role != state.RoleNode {
		panic("member: the benchmark node is missing")
	}
	return state.FID(s.Key(kid).Owner)
}

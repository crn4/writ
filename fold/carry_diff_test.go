package fold

import (
	"fmt"
	"math/rand/v2"
	"testing"

	"github.com/crn4/writ/params"
	"github.com/crn4/writ/state"
)

type simTx struct {
	tx     []byte
	author string
	revoke bool
}

type carrySim struct {
	t       *testing.T
	r       *rand.Rand
	n       *net
	ch      *Chain
	mempool []simTx
	era     map[string]string
	k       int
	probes  bool
	log     []string
}

func (s *carrySim) committedCounter(author string) uint64 {
	if author == "root" {
		return s.ch.f.s.LastCounter(state.NoKey)
	}
	k, ok := s.ch.f.s.KeyByID(s.n.id(author))
	if !ok {
		return 0
	}
	return s.ch.f.s.LastCounter(k)
}

func (s *carrySim) pending(author string) uint64 {
	var c uint64
	for _, m := range s.mempool {
		if m.author == author && !m.revoke {
			c++
		}
	}
	return c
}

func (s *carrySim) counterFor(author string) uint64 {
	base := s.committedCounter(author)
	switch x := s.r.IntN(10); {
	case x < 8:
		return base + s.pending(author) + 1
	case x < 9:
		return base + 1
	default:
		return base + uint64(s.r.IntN(4)) + 1
	}
}

func (s *carrySim) gen() simTx {
	n := s.n
	n.hold = true
	authors := []string{"A", "B", "C"}
	a := authors[s.r.IntN(len(authors))]
	s.k++
	var author string
	revoke := false
	switch x := s.r.IntN(20); {
	case x == 0:
		author, revoke = "root", true
		victim := authors[s.r.IntN(len(authors))]
		if err := n.revokeEra("root", "", s.era[victim]); err != nil {
			s.t.Fatal(err)
		}
	case x == 1:
		author = "root"
		victim := authors[s.r.IntN(len(authors))]
		n.counters["root"] = s.counterFor("root") - 1
		name := fmt.Sprintf("e%s%d", victim, s.k)
		if err := n.grant("root", "", victim, name, caps("t1", adminActs...), 500, term(3650)); err != nil {
			s.t.Fatal(err)
		}
		s.era[victim] = name
	default:
		author = a
		n.counters[a] = s.counterFor(a) - 1
		if err := n.enroll(a, s.era[a], fmt.Sprintf("n%d", s.k), "t1"); err != nil {
			s.t.Fatal(err)
		}
	}
	txs := n.take()
	return simTx{tx: txs[0], author: author, revoke: revoke}
}

func (s *carrySim) check(tx []byte) error {
	if s.probes {
		_, err := s.ch.CheckAt(tx, s.ch.f.last+uint64(s.r.IntN(5)), uint64(s.r.IntN(3)))
		return err
	}
	return s.ch.Check(tx)
}

func (s *carrySim) reference(tx []byte) error {
	ref := NewChecker(s.ch.f.s, s.n.f.verify, s.ch.f.last)
	for _, m := range s.mempool {
		_ = ref.Check(m.tx)
	}
	return ref.Check(tx)
}

func (s *carrySim) checkTxNew(where string) {
	g := s.gen()
	var want error
	if !s.probes {
		want = s.reference(g.tx)
	}
	got := s.check(g.tx)
	if !s.probes && (got == nil) != (want == nil) {
		s.t.Fatalf("%s: CheckTx of %s's op: carried checker %v, recheck of the mempool %v\nlog:\n%v", where, g.author, got, want, s.log)
	}
	s.log = append(s.log, fmt.Sprintf("%s new %s -> %v", where, g.author, got))
	if got == nil {
		s.mempool = append(s.mempool, g)
	}
	if s.r.IntN(4) == 0 && len(s.mempool) > 0 {
		m := s.mempool[s.r.IntN(len(s.mempool))]
		if err := s.check(m.tx); err == nil && !m.revoke {
			s.t.Fatalf("%s: a pending op was accepted twice", where)
		}
	}
}

func (s *carrySim) propose(txs [][]byte, t uint64) [][]byte {
	for len(txs) > 0 {
		errs := make([]error, len(txs))
		if err := s.ch.Propose(txs, t, errs); err != nil {
			s.t.Fatal(err)
		}
		var keep [][]byte
		for i, tx := range txs {
			if errs[i] == nil {
				keep = append(keep, tx)
			}
		}
		if len(keep) == len(txs) {
			break
		}
		txs = keep
	}
	return txs
}

func (s *carrySim) block() {
	var txs [][]byte
	for _, m := range s.mempool {
		if s.r.IntN(3) > 0 {
			txs = append(txs, m.tx)
		}
	}
	if s.r.IntN(4) == 0 {
		g := s.gen()
		at := s.r.IntN(len(txs) + 1)
		txs = append(txs[:at], append([][]byte{g.tx}, txs[at:]...)...)
	}
	step := uint64(1 + s.r.IntN(3600))
	if s.r.IntN(10) == 0 {
		step = uint64(params.Day/2 + s.r.IntN(int(params.Day)))
	}
	t := s.ch.f.last + step
	s.n.now = t
	txs = s.propose(txs, t)
	errs := make([]error, len(txs))
	if err := s.ch.Propose(txs, t, errs); err != nil {
		s.t.Fatal(err)
	}
	for i, err := range errs {
		if err != nil {
			s.t.Fatalf("process proposal: tx %d: %v", i, err)
		}
	}
	if _, err := s.ch.Finalize(txs, t, errs); err != nil {
		s.t.Fatal(err)
	}
	for i, err := range errs {
		if err != nil {
			s.t.Fatalf("finalize: tx %d: %v", i, err)
		}
	}
	in := map[string]bool{}
	for _, tx := range txs {
		in[string(tx)] = true
	}
	kept := s.mempool[:0]
	for _, m := range s.mempool {
		if !in[string(m.tx)] {
			kept = append(kept, m)
		}
	}
	s.mempool = kept
	s.log = append(s.log, fmt.Sprintf("block at %d with %d txs, mempool %d, pool %d, kept %d", t, len(txs), len(s.mempool), len(s.ch.check.ends), s.ch.check.kept))
	for range s.r.IntN(3) {
		s.checkTxNew("between FinalizeBlock and the recheck")
	}
	if s.r.IntN(5) == 0 {
		s.propose(nil, t+1)
	}
	if len(s.mempool) > 0 {
		s.ch.ResetPool()
		kept := s.mempool[:0]
		for _, m := range s.mempool {
			if s.check(m.tx) == nil {
				kept = append(kept, m)
			}
		}
		s.mempool = kept
	}
}

func runCarrySim(t *testing.T, seed uint64, probes bool) {
	n := newNetWith(t, 1, func(p *params.Params) { p.DailyOps = 4 })
	era := map[string]string{}
	for _, a := range []string{"A", "B", "C"} {
		n.admin(a, "e"+a, "t1", 500, 3650)
		era[a] = "e" + a
	}
	s := &carrySim{t: t, r: rand.New(rand.NewPCG(seed, 99)), n: n, era: era, probes: probes}
	s.ch = NewChain(n.s, n.f.verify, n.now)
	for range 60 {
		for range s.r.IntN(5) {
			s.checkTxNew("between blocks")
			if s.r.IntN(6) == 0 {
				s.propose(s.pick(), s.ch.f.last+1)
			}
		}
		s.block()
	}
}

func (s *carrySim) pick() [][]byte {
	var txs [][]byte
	for _, m := range s.mempool {
		if s.r.IntN(2) == 0 {
			txs = append(txs, m.tx)
		}
	}
	return txs
}

func TestCheckerCarryMatchesRecheck(t *testing.T) {
	seeds := uint64(200)
	if testing.Short() {
		seeds = 20
	}
	for seed := range seeds {
		t.Run(fmt.Sprint("exact/", seed), func(t *testing.T) { runCarrySim(t, seed, false) })
		t.Run(fmt.Sprint("probes/", seed), func(t *testing.T) { runCarrySim(t, seed, true) })
	}
}

package fold

import (
	"sync/atomic"

	"github.com/crn4/writ/access"
	"github.com/crn4/writ/state"
)

type Chain struct {
	f     *Fold
	check *Checker
	build *access.Builder
	table atomic.Pointer[access.Table]
	hash  [32]byte
}

func NewChain(s *state.State, v Verifier, t uint64) *Chain {
	f := New(s, v)
	f.last = t
	c := &Chain{f: f, check: NewChecker(s, v, t), build: access.NewBuilder()}
	c.hash = s.Commit()
	c.table.Store(c.build.Build(s, t))
	return c
}

func NewReplica(s *state.State, v Verifier, t uint64) *Chain {
	f := New(s, v)
	f.last = t
	c := &Chain{f: f, build: access.NewBuilder()}
	c.hash = s.Commit()
	c.table.Store(c.build.Build(s, t))
	return c
}

func (c *Chain) Check(tx []byte) error {
	return c.check.Check(tx)
}

func (c *Chain) ResetPool() {
	c.check.Reset()
}

func (c *Chain) Propose(txs [][]byte, t uint64, errs []error) error {
	return c.check.Propose(txs, t, errs)
}

func (c *Chain) Finalize(txs [][]byte, t uint64, errs []error) ([32]byte, error) {
	if err := c.f.Block(txs, t, errs); err != nil {
		return [32]byte{}, err
	}
	h := c.f.s.Commit()
	if old := c.table.Load(); h == c.hash && t < old.ValidUntil() {
		c.table.Store(old.At(t))
	} else {
		c.table.Store(c.build.Build(c.f.s, t))
	}
	c.hash = h
	if c.check == nil {
		return h, nil
	}
	if ch, err := c.check.Committed(txs, t); err != nil || ch != h {
		panic("fold: the check state diverged from the committed state")
	}
	return h, nil
}

func (c *Chain) Tick(t uint64) ([32]byte, error) {
	return c.Finalize(nil, t, nil)
}

func (c *Chain) Replay(txs [][]byte, t uint64, errs []error) ([32]byte, error) {
	c.f.prime(txs)
	return c.Finalize(txs, t, errs)
}

func (c *Chain) Table() *access.Table {
	return c.table.Load()
}

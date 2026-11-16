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
	built [32]byte
	head  [32]byte
	at    uint64
	stale atomic.Bool
}

func NewChain(s *state.State, v Verifier, t uint64) *Chain {
	f := New(s, v)
	f.last = t
	c := &Chain{f: f, check: NewChecker(s, v, t), build: access.NewBuilder(), at: t}
	c.head = s.Commit()
	c.refresh()
	return c
}

func NewReplica(s *state.State, v Verifier, t uint64) *Chain {
	f := New(s, v)
	f.last = t
	c := &Chain{f: f, build: access.NewBuilder(), at: t}
	c.head = s.Commit()
	c.stale.Store(true)
	return c
}

func (c *Chain) Check(tx []byte) error {
	return c.check.Check(tx)
}

func (c *Chain) CheckAt(tx []byte, t, tol uint64) (uint64, error) {
	return c.check.CheckAt(tx, t, tol)
}

func (c *Chain) Try(tx []byte, t uint64) error {
	f := c.f
	lim := f.s.Params().Limits
	if err := f.env.Decode(tx, &lim); err != nil {
		return err
	}
	f.startBlock()
	m := f.s.Mark()
	err := f.Apply(&f.env, t)
	f.s.Rollback(m)
	return err
}

func (c *Chain) ResetPool() {
	c.check.Reset()
}

func (c *Chain) Propose(txs [][]byte, t uint64, errs []error) error {
	return c.check.Propose(txs, t, errs)
}

func (c *Chain) Finalize(txs [][]byte, t uint64, errs []error) ([32]byte, error) {
	h, err := c.apply(txs, t, errs)
	if err != nil {
		return h, err
	}
	c.refresh()
	return h, nil
}

func (c *Chain) Tick(t uint64) ([32]byte, error) {
	return c.Finalize(nil, t, nil)
}

func (c *Chain) Replay(txs [][]byte, t uint64, errs []error) ([32]byte, error) {
	c.f.prime(txs)
	h, err := c.apply(txs, t, errs)
	if err != nil {
		return h, err
	}
	c.stale.Store(true)
	return h, nil
}

func (c *Chain) apply(txs [][]byte, t uint64, errs []error) ([32]byte, error) {
	if err := c.f.Block(txs, t, errs); err != nil {
		return [32]byte{}, err
	}
	h := c.f.s.Commit()
	c.head, c.at = h, t
	if c.check == nil {
		return h, nil
	}
	if ch, err := c.check.Committed(txs, t); err != nil || ch != h {
		panic("fold: the check state diverged from the committed state")
	}
	return h, nil
}

func (c *Chain) refresh() {
	if old := c.table.Load(); old != nil && c.head == c.built && c.at < old.ValidUntil() {
		c.table.Store(old.At(c.at))
	} else {
		c.table.Store(c.build.Build(c.f.s, c.at))
	}
	c.built = c.head
	if c.stale.Load() {
		c.stale.Store(false)
	}
}

func (c *Chain) Table() *access.Table {
	if c.stale.Load() {
		c.refresh()
	}
	return c.table.Load()
}

func (c *Chain) Implements(v uint64) {
	c.f.known = v
	if c.check != nil {
		c.check.f.known = v
	}
}

func (c *Chain) Implemented(t uint64) bool {
	return c.f.s.Version(t) <= c.f.known
}

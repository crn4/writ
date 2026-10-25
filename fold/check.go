package fold

import (
	"github.com/crn4/writ/state"
)

type Checker struct {
	f    *Fold
	base state.Mark
	pool []byte
	ends []int
	errs []error
}

func NewChecker(committed *state.State, v Verifier, t uint64) *Checker {
	s := committed.Rebuilt()
	s.Commit()
	f := New(s, v)
	f.last = t
	f.startBlock()
	return &Checker{f: f, base: s.Mark()}
}

func (c *Checker) Check(tx []byte) error {
	lim := c.f.s.Params().Limits
	e := &c.f.env
	if err := e.Decode(tx, &lim); err != nil {
		return err
	}
	if err := c.f.Apply(e, c.f.last); err != nil {
		return err
	}
	c.pool = append(c.pool, tx...)
	c.ends = append(c.ends, len(c.pool))
	return nil
}

func (c *Checker) Propose(txs [][]byte, t uint64, errs []error) error {
	last := c.f.last
	c.f.s.Rollback(c.base)
	err := c.f.Block(txs, t, errs)
	c.f.s.Rollback(c.base)
	c.f.last = last
	c.replay()
	return err
}

func (c *Checker) replay() {
	lim := c.f.s.Params().Limits
	e := &c.f.env
	start := 0
	for _, end := range c.ends {
		if e.Decode(c.pool[start:end], &lim) != nil || c.f.Apply(e, c.f.last) != nil {
			panic("fold: the pool does not replay on the check state")
		}
		start = end
	}
}

func (c *Checker) Reset() {
	c.f.s.Rollback(c.base)
	c.f.startBlock()
	c.pool, c.ends = c.pool[:0], c.ends[:0]
}

func (c *Checker) Committed(txs [][]byte, t uint64) ([32]byte, error) {
	c.Reset()
	if cap(c.errs) < len(txs) {
		c.errs = make([]error, len(txs))
	}
	err := c.f.Block(txs, t, c.errs[:len(txs)])
	h := c.f.s.Commit()
	c.base = c.f.s.Mark()
	c.f.startBlock()
	return h, err
}

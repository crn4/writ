package fold

import (
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

type Checker struct {
	f    *Fold
	base state.Mark
	pool []byte
	ends []int
	at   []uint64
	errs []error
	held []byte
	hend []int
	hat  []uint64
	kept int
	hold bool
	tail int
	from uint64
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
	_, err := c.CheckAt(tx, c.f.last, 0)
	return err
}

func (c *Checker) CheckAt(tx []byte, t, tol uint64) (uint64, error) {
	c.carry()
	lim := c.f.s.Params().Limits
	e := &c.f.env
	if err := e.Decode(tx, &lim); err != nil {
		return 0, err
	}
	if e.Op.Kind == op.KindUpgrade && e.Op.Body.Upgrade.Version > c.f.known {
		return 0, ErrNewRules
	}
	var err error
	ps := probes(t, tol, c.f.last)
	for i, p := range ps {
		if i > 0 && (p == ps[0] || p == ps[i-1]) {
			continue
		}
		if err = c.f.Apply(e, p); err == nil {
			c.pool = append(c.pool, tx...)
			c.ends = append(c.ends, len(c.pool))
			c.at = append(c.at, p)
			return e.Op.NotAfter, nil
		}
		if err == ErrSignature {
			return 0, err
		}
	}
	return 0, err
}

func probes(t, tol, floor uint64) [3]uint64 {
	lo := floor
	if t > tol && t-tol > floor {
		lo = t - tol
	}
	hi := max(t, floor) + tol
	if hi < tol {
		hi = ^uint64(0)
	}
	return [3]uint64{max(t, floor), lo, hi}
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
	for i, end := range c.ends {
		if e.Decode(c.pool[start:end], &lim) != nil || c.f.Apply(e, c.at[i]) != nil {
			panic("fold: the pool does not replay on the check state")
		}
		start = end
	}
}

func (c *Checker) Reset() {
	c.clear()
	c.drop()
}

func (c *Checker) clear() {
	c.f.s.Rollback(c.base)
	c.f.startBlock()
	c.pool, c.ends, c.at = c.pool[:0], c.ends[:0], c.at[:0]
	c.kept = 0
}

func (c *Checker) drop() {
	c.held, c.hend, c.hat = c.held[:0], c.hend[:0], c.hat[:0]
	c.hold = false
}

func (c *Checker) Committed(txs [][]byte, t uint64) ([32]byte, error) {
	stale := c.kept
	c.held, c.pool = c.pool, c.held
	c.hend, c.ends = c.ends, c.hend
	c.hat, c.at = c.at, c.hat
	c.clear()
	if cap(c.errs) < len(txs) {
		c.errs = make([]error, len(txs))
	}
	err := c.f.Block(txs, t, c.errs[:len(txs)])
	h := c.f.s.Commit()
	c.base = c.f.s.Mark()
	c.f.startBlock()
	c.hold, c.tail, c.from = len(c.hend) > stale, stale, t
	return h, err
}

func (c *Checker) carry() {
	if !c.hold {
		return
	}
	lim := c.f.s.Params().Limits
	e := &c.f.env
	start := 0
	for i, end := range c.hend {
		tx := c.held[start:end]
		start = end
		if i < c.tail {
			continue
		}
		p := max(c.hat[i], c.from)
		if e.Decode(tx, &lim) != nil || c.f.Apply(e, p) != nil {
			continue
		}
		c.pool = append(c.pool, tx...)
		c.ends = append(c.ends, len(c.pool))
		c.at = append(c.at, p)
	}
	c.drop()
	c.kept = len(c.ends)
}

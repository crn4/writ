package mobile

import (
	"sync"
	"time"
)

type change struct {
	mu  sync.Mutex
	gen uint64
	ch  chan struct{}
}

func newChange() *change { return &change{ch: make(chan struct{})} }

func (c *change) notify() {
	c.mu.Lock()
	c.gen++
	close(c.ch)
	c.ch = make(chan struct{})
	c.mu.Unlock()
}

func (c *change) current() (uint64, <-chan struct{}) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.gen, c.ch
}

func (c *Core) WaitChange(after uint64, timeout time.Duration) uint64 {
	gen, ch := c.changed.current()
	if gen != after {
		return gen
	}
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case <-ch:
	case <-t.C:
	}
	gen, _ = c.changed.current()
	return gen
}

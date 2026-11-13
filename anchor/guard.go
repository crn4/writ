package anchor

import (
	"crypto/sha256"
	"sync"
	"time"
)

type waiting struct {
	seen     time.Time
	notAfter uint64
}

type guard struct {
	mu   sync.Mutex
	wait map[[32]byte]waiting
}

func newGuard() *guard {
	return &guard{wait: make(map[[32]byte]waiting)}
}

func (g *guard) add(tx []byte, now time.Time, notAfter uint64) {
	h := sha256.Sum256(tx)
	g.mu.Lock()
	if _, ok := g.wait[h]; !ok {
		g.wait[h] = waiting{seen: now, notAfter: notAfter}
	}
	g.mu.Unlock()
}

func (g *guard) drop(tx []byte) {
	h := sha256.Sum256(tx)
	g.mu.Lock()
	delete(g.wait, h)
	g.mu.Unlock()
}

func (g *guard) old(now time.Time, x time.Duration) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, w := range g.wait {
		if now.Sub(w.seen) > x {
			return true
		}
	}
	return false
}

func (g *guard) keep(now time.Time, x time.Duration, inPool func([32]byte) bool) {
	g.mu.Lock()
	for h, w := range g.wait {
		if now.Sub(w.seen) > x && !inPool(h) {
			delete(g.wait, h)
		}
	}
	g.mu.Unlock()
}

func (g *guard) stuck(now time.Time, x time.Duration) bool {
	t := uint64(now.Unix())
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, w := range g.wait {
		if w.notAfter >= t && now.Sub(w.seen) > x {
			return true
		}
	}
	return false
}

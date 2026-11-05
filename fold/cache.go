package fold

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash"
	"slices"

	"github.com/crn4/writ/sig"
)

const MaxCacheLog = 24

var ErrCacheSize = errors.New("fold: signature cache size out of range")

var cacheDomain = [...]byte{'w', 'r', 'i', 't', '/', 's', 'i', 'g', 0}

type cacheSlot struct {
	key  [sha256.Size]byte
	used bool
}

type SigCache struct {
	v       Verifier
	pending [][sha256.Size]byte
	slots   []cacheSlot
	mask    uint64
	h       hash.Hash
	sum     [sha256.Size]byte
	head    [2]byte
	b       sig.Batch
}

func NewSigCache(v Verifier, log uint8) (*SigCache, error) {
	if log > MaxCacheLog {
		return nil, ErrCacheSize
	}
	n := 1 << log
	return &SigCache{v: v, slots: make([]cacheSlot, n), mask: uint64(n - 1), h: sha256.New()}, nil
}

func (c *SigCache) digest(alg sig.Alg, key []byte, msg []byte, s *sig.Signature) {
	c.h.Reset()
	c.h.Write(cacheDomain[:])
	c.head = [2]byte{byte(alg), byte(len(key))}
	c.h.Write(c.head[:])
	c.h.Write(key)
	c.h.Write(s[:])
	c.h.Write(msg)
	c.h.Sum(c.sum[:0])
}

func (c *SigCache) slot(d *[sha256.Size]byte) *cacheSlot {
	return &c.slots[binary.LittleEndian.Uint64(d[:])&c.mask]
}

func (c *SigCache) Verify(alg sig.Alg, key []byte, msg []byte, s *sig.Signature) bool {
	if len(key) > sig.MaxKeySize {
		return false
	}
	c.digest(alg, key, msg, s)
	slot := c.slot(&c.sum)
	if slot.used && slot.key == c.sum {
		return true
	}
	if !c.v.Verify(alg, key, msg, s) {
		return false
	}
	slot.key, slot.used = c.sum, true
	return true
}

func (c *SigCache) batch(buf []byte, pend []pendingSig) {
	if _, plain := c.v.(Ed25519P256); !plain {
		return
	}
	c.pending = slices.Grow(c.pending[:0], len(pend))
	c.b.Reset()
	c.b.Grow(len(pend))
	for _, p := range pend {
		key, msg := buf[p.key.off:p.key.off+p.key.n], buf[p.msg.off:p.msg.off+p.msg.n]
		c.digest(sig.Ed25519, key, msg, p.sig)
		if slot := c.slot(&c.sum); slot.used && slot.key == c.sum {
			continue
		}
		c.b.Add(sig.Ed25519, key, msg, p.sig)
		c.pending = append(c.pending, c.sum)
	}
	if len(c.pending) < 2 {
		c.b.Reset()
		return
	}
	c.b.Verify()
	for i := range c.pending {
		if c.b.Valid(i) {
			slot := c.slot(&c.pending[i])
			slot.key, slot.used = c.pending[i], true
		}
	}
	c.b.Reset()
}

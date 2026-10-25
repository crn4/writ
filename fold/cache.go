package fold

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash"

	"github.com/hdevalence/ed25519consensus"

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

type batchItem struct {
	key []byte
	msg []byte
	sig *sig.Signature
}

func (c *SigCache) batch(items []batchItem) {
	if _, plain := c.v.(Ed25519P256); !plain {
		return
	}
	c.pending = c.pending[:0]
	var v ed25519consensus.BatchVerifier
	for _, it := range items {
		if _, err := sig.ParsePublicKey(sig.Ed25519, it.key); err != nil {
			continue
		}
		c.digest(sig.Ed25519, it.key, it.msg, it.sig)
		if slot := c.slot(&c.sum); slot.used && slot.key == c.sum {
			continue
		}
		if len(c.pending) == 0 {
			v = ed25519consensus.NewPreallocatedBatchVerifier(len(items))
		}
		v.Add(it.key, it.msg, it.sig[:])
		c.pending = append(c.pending, c.sum)
	}
	if len(c.pending) < 2 || !v.Verify() {
		return
	}
	for i := range c.pending {
		slot := c.slot(&c.pending[i])
		slot.key, slot.used = c.pending[i], true
	}
}

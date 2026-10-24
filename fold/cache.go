package fold

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash"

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
	v     Verifier
	slots []cacheSlot
	mask  uint64
	h     hash.Hash
	sum   [sha256.Size]byte
	head  [2]byte
}

func NewSigCache(v Verifier, log uint8) (*SigCache, error) {
	if log > MaxCacheLog {
		return nil, ErrCacheSize
	}
	n := 1 << log
	return &SigCache{v: v, slots: make([]cacheSlot, n), mask: uint64(n - 1), h: sha256.New()}, nil
}

func (c *SigCache) Verify(alg sig.Alg, key []byte, msg []byte, s *sig.Signature) bool {
	if len(key) > sig.MaxKeySize {
		return false
	}
	c.h.Reset()
	c.h.Write(cacheDomain[:])
	c.head = [2]byte{byte(alg), byte(len(key))}
	c.h.Write(c.head[:])
	c.h.Write(key)
	c.h.Write(s[:])
	c.h.Write(msg)
	c.h.Sum(c.sum[:0])
	slot := &c.slots[binary.LittleEndian.Uint64(c.sum[:])&c.mask]
	if slot.used && slot.key == c.sum {
		return true
	}
	if !c.v.Verify(alg, key, msg, s) {
		return false
	}
	slot.key, slot.used = c.sum, true
	return true
}

package sig

import (
	"slices"

	"github.com/hdevalence/ed25519consensus"
)

type batchEntry struct {
	key     []byte
	msg     []byte
	sig     *Signature
	alg     Alg
	batched bool
	ok      bool
}

type Batch struct {
	entries []batchEntry
}

func (b *Batch) Add(alg Alg, key, msg []byte, s *Signature) {
	b.entries = append(b.entries, batchEntry{alg: alg, key: key, msg: msg, sig: s})
}

func (b *Batch) Grow(n int) {
	b.entries = slices.Grow(b.entries, n)
}

func (b *Batch) Len() int {
	return len(b.entries)
}

func (b *Batch) Valid(i int) bool {
	return b.entries[i].ok
}

func (b *Batch) Reset() {
	clear(b.entries)
	b.entries = b.entries[:0]
}

func (b *Batch) Verify() bool {
	batched := 0
	for i := range b.entries {
		e := &b.entries[i]
		pub, err := ParsePublicKey(e.alg, e.key)
		e.batched, e.ok = false, false
		switch {
		case err != nil:
		case e.alg == Ed25519:
			e.batched = true
			batched++
		default:
			e.ok = pub.Verify(e.msg, e.sig)
		}
	}
	if batched > 1 {
		v := ed25519consensus.NewPreallocatedBatchVerifier(batched)
		for i := range b.entries {
			if e := &b.entries[i]; e.batched {
				v.Add(e.key, e.msg, e.sig[:])
			}
		}
		if v.Verify() {
			for i := range b.entries {
				if e := &b.entries[i]; e.batched {
					e.ok = true
				}
			}
			return b.all()
		}
	}
	for i := range b.entries {
		if e := &b.entries[i]; e.batched {
			e.ok = ed25519consensus.Verify(e.key, e.msg, e.sig[:])
		}
	}
	return b.all()
}

func (b *Batch) all() bool {
	for i := range b.entries {
		if !b.entries[i].ok {
			return false
		}
	}
	return true
}

package merkle

import (
	"crypto/sha256"
	"math/bits"
	"slices"
)

type Hash = [sha256.Size]byte

const nodePrefix = 0x01

var emptyRoot = sha256.Sum256(nil)

type Tree struct {
	levels [][]Hash
	dirty  []uint32
	root   Hash
	stale  bool
}

func (t *Tree) Len() int {
	if len(t.levels) == 0 {
		return 0
	}
	return len(t.levels[0])
}

func (t *Tree) Append(leaf Hash) {
	if len(t.levels) == 0 {
		t.levels = append(t.levels, nil)
	}
	t.levels[0] = append(t.levels[0], leaf)
	t.dirty = append(t.dirty, uint32(len(t.levels[0])-1))
	t.stale = true
}

func (t *Tree) Set(i uint32, leaf Hash) {
	t.levels[0][i] = leaf
	t.dirty = append(t.dirty, i)
	t.stale = true
}

func (t *Tree) Root() Hash {
	if t.Len() == 0 {
		return emptyRoot
	}
	if t.stale {
		t.rehash()
		t.root = t.peaks()
		t.stale = false
	}
	return t.root
}

func (t *Tree) rehash() {
	slices.Sort(t.dirty)
	dirty := slices.Compact(t.dirty)
	n := uint32(t.Len())
	for h := 1; n>>h > 0; h++ {
		if len(t.levels) == h {
			t.levels = append(t.levels, nil)
		}
		complete := n >> h
		level := t.levels[h]
		if uint32(len(level)) < complete {
			level = slices.Grow(level, int(complete)-len(level))[:complete]
		}
		below := t.levels[h-1]
		w := 0
		for _, i := range dirty {
			p := i >> 1
			if p >= complete || (w > 0 && dirty[w-1] == p) {
				continue
			}
			level[p] = hashNode(&below[2*p], &below[2*p+1])
			dirty[w] = p
			w++
		}
		t.levels[h] = level
		dirty = dirty[:w]
	}
	t.dirty = t.dirty[:0]
}

func (t *Tree) peaks() Hash {
	n := uint32(t.Len())
	h := bits.TrailingZeros32(n)
	acc := t.levels[h][n>>h-1]
	for rest := n >> (h + 1); rest > 0; rest >>= 1 {
		h++
		if rest&1 == 1 {
			acc = hashNode(&t.levels[h][rest-1], &acc)
		}
	}
	return acc
}

func hashNode(l, r *Hash) Hash {
	var buf [1 + 2*sha256.Size]byte
	buf[0] = nodePrefix
	copy(buf[1:], l[:])
	copy(buf[1+sha256.Size:], r[:])
	return sha256.Sum256(buf[:])
}

func Collapse(level []Hash) Hash {
	if len(level) == 0 {
		return emptyRoot
	}
	for n := len(level); n > 1; n = (n + 1) / 2 {
		for i := 0; i+1 < n; i += 2 {
			level[i/2] = hashNode(&level[i], &level[i+1])
		}
		if n%2 == 1 {
			level[n/2] = level[n-1]
		}
	}
	return level[0]
}

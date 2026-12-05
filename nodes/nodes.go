package nodes

import (
	"bytes"
	"slices"

	"github.com/crn4/writ/access"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/state"
)

type Node struct {
	ID       op.KeyID
	Fact     state.FID
	Key      sig.PublicKey
	Personal bool
}

type Pool struct {
	ID   op.KeyID
	Fact state.FID
	Key  sig.PublicKey
}

type Directory struct {
	Table *access.Table
	ids   []Node
	pools []Pool
}

func Build(s *state.State, tb *access.Table, old *Directory) *Directory {
	var ids []Node
	var pools []Pool
	for i := range s.FactCount() {
		f := state.FID(i)
		switch kind := s.Fact(f).Kind; {
		case kind == state.FactNode && tb.InForce(f):
			n := s.Node(f)
			k := s.Key(n.Key)
			if pk, ok := old.parsed(&k.ID, k.Alg, k.Raw()); ok {
				ids = append(ids, Node{k.ID, f, pk, n.Personal})
			}
		case kind == state.FactPool && s.HolderInForce(f, tb.Time()):
			k := s.Key(s.Pool(f).Key)
			if pk, ok := old.parsed(&k.ID, k.Alg, k.Raw()); ok {
				pools = append(pools, Pool{k.ID, f, pk})
			}
		}
	}
	slices.SortFunc(ids, func(a, b Node) int { return bytes.Compare(a.ID[:], b.ID[:]) })
	slices.SortFunc(pools, func(a, b Pool) int { return bytes.Compare(a.ID[:], b.ID[:]) })
	return &Directory{Table: tb, ids: ids, pools: pools}
}

func (d *Directory) parsed(id *op.KeyID, alg sig.Alg, raw []byte) (sig.PublicKey, bool) {
	if d != nil {
		if n, ok := d.Lookup(id); ok && SameKey(&n.Key, alg, raw) {
			return n.Key, true
		}
		if p, ok := d.Pool(id); ok && SameKey(&p.Key, alg, raw) {
			return p.Key, true
		}
	}
	return parse(alg, raw)
}

func parse(alg sig.Alg, raw []byte) (sig.PublicKey, bool) {
	var b [sig.MaxKeySize]byte
	if len(raw) > len(b) {
		return sig.PublicKey{}, false
	}
	pk, err := sig.ParsePublicKey(alg, b[:copy(b[:], raw)])
	return pk, err == nil
}

func SameKey(k *sig.PublicKey, alg sig.Alg, raw []byte) bool {
	var b [sig.MaxKeySize]byte
	return k.Alg() == alg && bytes.Equal(k.AppendBytes(b[:0]), raw)
}

func (d *Directory) With(tb *access.Table) *Directory {
	return &Directory{Table: tb, ids: d.ids, pools: d.pools}
}

func (d *Directory) Len() int { return len(d.ids) }

func (d *Directory) Lookup(id *op.KeyID) (*Node, bool) {
	lo, hi := 0, len(d.ids)
	for lo < hi {
		if m := int(uint(lo+hi) >> 1); bytes.Compare(d.ids[m].ID[:], id[:]) < 0 {
			lo = m + 1
		} else {
			hi = m
		}
	}
	if lo == len(d.ids) || d.ids[lo].ID != *id {
		return nil, false
	}
	return &d.ids[lo], true
}

func (d *Directory) Pool(id *op.KeyID) (*Pool, bool) {
	lo, hi := 0, len(d.pools)
	for lo < hi {
		if m := int(uint(lo+hi) >> 1); bytes.Compare(d.pools[m].ID[:], id[:]) < 0 {
			lo = m + 1
		} else {
			hi = m
		}
	}
	if lo == len(d.pools) || d.pools[lo].ID != *id {
		return nil, false
	}
	return &d.pools[lo], true
}

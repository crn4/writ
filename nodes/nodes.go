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

func Build(s *state.State, tb *access.Table) *Directory {
	var ids []Node
	var pools []Pool
	for i := range s.FactCount() {
		f := state.FID(i)
		switch kind := s.Fact(f).Kind; {
		case kind == state.FactNode && tb.InForce(f):
			n := s.Node(f)
			k := s.Key(n.Key)
			if pk, err := sig.ParsePublicKey(k.Alg, k.Raw()); err == nil {
				ids = append(ids, Node{k.ID, f, pk, n.Personal})
			}
		case kind == state.FactPool && s.HolderInForce(f, tb.Time()):
			k := s.Key(s.Pool(f).Key)
			if pk, err := sig.ParsePublicKey(k.Alg, k.Raw()); err == nil {
				pools = append(pools, Pool{k.ID, f, pk})
			}
		}
	}
	slices.SortFunc(ids, func(a, b Node) int { return bytes.Compare(a.ID[:], b.ID[:]) })
	slices.SortFunc(pools, func(a, b Pool) int { return bytes.Compare(a.ID[:], b.ID[:]) })
	return &Directory{Table: tb, ids: ids, pools: pools}
}

func (d *Directory) With(tb *access.Table) *Directory {
	return &Directory{Table: tb, ids: d.ids, pools: d.pools}
}

func (d *Directory) Len() int { return len(d.ids) }

func (d *Directory) Lookup(id *op.KeyID) (*Node, bool) {
	i, ok := slices.BinarySearchFunc(d.ids, id, func(e Node, id *op.KeyID) int { return bytes.Compare(e.ID[:], id[:]) })
	if !ok {
		return nil, false
	}
	return &d.ids[i], true
}

func (d *Directory) Pool(id *op.KeyID) (*Pool, bool) {
	i, ok := slices.BinarySearchFunc(d.pools, id, func(e Pool, id *op.KeyID) int { return bytes.Compare(e.ID[:], id[:]) })
	if !ok {
		return nil, false
	}
	return &d.pools[i], true
}

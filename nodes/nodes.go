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
	ID   op.KeyID
	Fact state.FID
	Key  sig.PublicKey
}

type Directory struct {
	Table *access.Table
	ids   []Node
}

func Build(s *state.State, tb *access.Table) *Directory {
	var ids []Node
	for i := range s.Facts() {
		f := state.FID(i)
		if s.Fact(f).Kind != state.FactNode || !tb.InForce(f) {
			continue
		}
		k := s.Key(s.Node(f).Key)
		if pk, err := sig.ParsePublicKey(k.Alg, k.Raw()); err == nil {
			ids = append(ids, Node{k.ID, f, pk})
		}
	}
	slices.SortFunc(ids, func(a, b Node) int { return bytes.Compare(a.ID[:], b.ID[:]) })
	return &Directory{Table: tb, ids: ids}
}

func (d *Directory) With(tb *access.Table) *Directory {
	return &Directory{Table: tb, ids: d.ids}
}

func (d *Directory) Len() int { return len(d.ids) }

func (d *Directory) Lookup(id *op.KeyID) (*Node, bool) {
	i, ok := slices.BinarySearchFunc(d.ids, id, func(e Node, id *op.KeyID) int { return bytes.Compare(e.ID[:], id[:]) })
	if !ok {
		return nil, false
	}
	return &d.ids[i], true
}

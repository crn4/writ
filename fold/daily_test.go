package fold

import (
	"testing"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
)

func TestDailyOps(t *testing.T) {
	n := newNetWith(t, 1, func(p *params.Params) { p.DailyOps = 3 })
	n.admin("A", "a", "t1", 3, 6)
	allow := func() error { return n.assertAllow("A", "a", "t1", "t1") }
	steps := []struct {
		name string
		run  func() error
		want error
	}{
		{"first", func() error { return n.grant("A", "a", "U", "u", enrT1(), 1, term(5)) }, nil},
		{"second", func() error { return n.enroll("A", "a", "n1", "t1") }, nil},
		{"third", allow, nil},
		{"one over the limit", allow, ErrDaily},
		{"a Revoke is exempt", func() error { return n.revokeEra("A", "a", "u") }, nil},
		{"another subject's own counter", func() error { return n.enroll("B", "b", "n2", "t1") }, nil},
		{"a node key's own counter", func() error {
			return n.send(call{author: "n1", kind: op.KindRetire, body: func(b *op.Body) { b.Retire = op.Retire{Node: n.facts["n1"]} }})
		}, nil},
		{"still over the limit", allow, ErrDaily},
		{"the next day", func() error { n.tick(1); return allow() }, nil},
	}
	n.admin("B", "b", "t1", 3, 6)
	for _, st := range steps {
		if err := st.run(); err != st.want {
			t.Fatalf("%s: %v, want %v", st.name, err, st.want)
		}
	}
}

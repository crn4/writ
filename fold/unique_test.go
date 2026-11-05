package fold

import (
	"testing"

	"github.com/crn4/writ/op"
)

func (n *net) enrollAt(author, era, key, name string, ipv4 [4]byte) error {
	n.wg++
	n.privs[key] = priv(key)
	err := n.send(call{author: author, era: era, kind: op.KindEnroll, sign: []string{key}, body: func(b *op.Body) {
		b.Enroll = op.Enroll{Node: n.pub(key), WireGuard: [32]byte{n.wg, 0x55}, Owner: op.Owner{Area: path("t1")}, Name: []byte(name),
			HasIPv4: ipv4 != [4]byte{}, IPv4: ipv4, Tags: must(op.NewPaths())}
	}})
	if err == nil {
		a, cnt := n.lastRef(author)
		n.facts[key] = op.FactRef{Author: a, Counter: cnt}
	}
	return err
}

func (n *net) unique(stage string) {
	n.t.Helper()
	n.s.Commit()
	for _, s := range []struct {
		what string
		err  error
	}{
		{"live", n.s.CheckUnique(n.now)},
		{"rebuilt", n.s.Rebuilt().CheckUnique(n.now)},
		{"restored", restore(n.t, n.s, 2).CheckUnique(n.now)},
	} {
		if s.err != nil {
			n.t.Fatalf("%s, %s: %v", stage, s.what, s.err)
		}
	}
}

func TestUniqueAfterReuse(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 20, 60)
	ip := [4]byte{100, 64, 0, 7}
	n.okErr(n.enrollAt("A", "a", "srv", "srv", ip))
	n.unique("enrolled")
	if err := n.enrollAt("A", "a", "dup", "srv", [4]byte{}); err != ErrTaken {
		t.Fatalf("a taken name: %v", err)
	}
	if err := n.enrollAt("A", "a", "dupip", "other", ip); err != ErrTaken {
		t.Fatalf("a taken address: %v", err)
	}
	n.privs["srv2"] = priv("srv2")
	n.wg++
	n.okErr(n.send(call{author: "A", era: "a", kind: op.KindEnroll, sign: []string{"srv2", "srv"}, body: func(b *op.Body) {
		b.Enroll = op.Enroll{Node: n.pub("srv2"), WireGuard: [32]byte{n.wg, 0x66}, Owner: op.Owner{Area: path("t1")}, Name: []byte("srv"),
			HasIPv4: true, IPv4: ip, Tags: must(op.NewPaths()), HasReplace: true, Replace: op.Replace{Node: n.facts["srv"], Transfer: true}}
	}}))
	a, cnt := n.lastRef("A")
	n.facts["srv2"] = op.FactRef{Author: a, Counter: cnt}
	n.unique("transferred within the quarantine")
	n.okErr(n.enrollAt("A", "a", "web", "web", [4]byte{100, 64, 0, 8}))
	n.okErr(n.retire("A", "a", "web"))
	n.unique("retired")
	if err := n.enrollAt("A", "a", "web2", "web", [4]byte{}); err != ErrTaken {
		t.Fatalf("a quarantined name: %v", err)
	}
	n.tick(8)
	n.okErr(n.enrollAt("A", "a", "web2", "web", [4]byte{100, 64, 0, 8}))
	n.unique("reused after the quarantine")
	n.okErr(n.retire("A", "a", "srv2"))
	n.tick(8)
	n.okErr(n.enrollAt("A", "a", "srv3", "srv", ip))
	n.unique("a transferred name reused after the quarantine")
}

func TestUniqueLabelReuse(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 5, 60)
	n.okErr(n.grant("root", "", "Bob", "b1", ownT1(), 2, term(30)))
	if err := n.grant("root", "", "BOB", "b2", ownT1(), 2, term(30)); err != ErrTaken {
		t.Fatalf("a taken label: %v", err)
	}
	n.okErr(n.revokeSubject("root", "Bob"))
	n.unique("revoked")
	if err := n.grant("root", "", "BOB", "b2", ownT1(), 2, term(30)); err != ErrTaken {
		t.Fatalf("a quarantined label: %v", err)
	}
	n.tick(8)
	n.okErr(n.grant("root", "", "BOB", "b2", ownT1(), 2, term(30)))
	n.unique("label reused after the quarantine")
}

package fold

import (
	"encoding/binary"
	"strings"
	"testing"

	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/dns"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

func lookup(t *testing.T, tb *dns.Table, s *state.State, name string) []byte {
	t.Helper()
	q := []byte{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, l := range strings.Split(name, ".") {
		q = append(q, byte(len(l)))
		q = append(q, l...)
	}
	q = append(q, 0, 0, 28, 0, 1)
	p := s.Params()
	var buf [dns.MaxReply]byte
	r := dns.Respond(tb, dns.Zone(p.NetworkName.Bytes()), q, buf[:])
	if len(r) < 12 || binary.BigEndian.Uint16(r[6:]) == 0 {
		return nil
	}
	return r[len(r)-16:]
}

func TestDNSNamesFromState(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 6, 6)
	n.okErr(n.enroll("A", "a", "web", "t1"))
	n.okErr(n.enroll("A", "a", "phone", ""))
	n.okErr(n.enroll("A", "a", "db", "t1"))
	old := n.fid("web")
	n.privs["web-new"] = priv("web-new")
	if err := n.send(call{author: "A", era: "a", kind: op.KindEnroll, sign: []string{"web-new", "web"}, body: func(b *op.Body) {
		b.Enroll = op.Enroll{Node: n.pub("web-new"), WireGuard: [32]byte{99}, Owner: op.Owner{Area: path("t1")}, Name: []byte("web"),
			Tags: must(op.NewPaths()), HasReplace: true, Replace: op.Replace{Node: n.facts["web"], Transfer: true}}
	}}); err != nil {
		t.Fatal(err)
	}
	a, cnt := n.lastRef("A")
	n.facts["web-new"] = op.FactRef{Author: a, Counter: cnt}
	addr := func(b byte) [16]byte { return [16]byte{0: 0xfd, 15: b} }
	c := &dataplane.Config{Self: n.fid("db"), IPv6: addr(1), Peers: []dataplane.Peer{
		{Node: old, IPv6: addr(2)}, {Node: n.fid("web-new"), IPv6: addr(3)}, {Node: n.fid("phone"), IPv6: addr(4)}}}
	tb := dns.Build(n.s, c, 5)
	for _, q := range []struct {
		name string
		want byte
	}{{"db.t1.writ.internal", 1}, {"web.t1.writ.internal", 3}, {"phone.a.user.writ.internal", 4}} {
		got := lookup(t, tb, n.s, q.name)
		if a := addr(q.want); string(got) != string(a[:]) {
			t.Errorf("%s: %x", q.name, got)
		}
	}
	if tb.Len() != 3 {
		t.Fatalf("%d names, want 3", tb.Len())
	}
}

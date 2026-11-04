package fold

import (
	"errors"
	"slices"
	"testing"

	"github.com/crn4/writ/access"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

func TestBuildMember(t *testing.T) {
	member := []byte("member key of 32 bytes, ed25519")
	for _, c := range []struct {
		name  string
		run   func(n *net)
		peers []string
		err   error
	}{
		{"linked nodes only", func(n *net) {
			n.okErr(n.pool("A", "a", "p", "t1", 1, "t1"))
			n.okErr(n.assertAllow("B", "b", "t1", "t2"))
		}, []string{"n2"}, nil},
		{"no rule", func(n *net) {
			n.okErr(n.pool("A", "a", "p", "t1", 1, "t1"))
		}, nil, nil},
		{"never a personal device", func(n *net) {
			n.okErr(n.pool("U", "u", "p", "t1", 1, "t1"))
			n.okErr(n.allowToUser("U", "u", "t1"))
			n.okErr(n.assertAllow("B", "b", "t1", "t2"))
		}, []string{"n2"}, nil},
		{"both tags", func(n *net) {
			n.okErr(n.pool("A", "a", "p", "t1", 1, "t1"))
			n.okErr(n.assertAllow("A", "a", "t1", "t1"))
			n.okErr(n.assertAllow("B", "b", "t1", "t2"))
		}, []string{"n1", "n2"}, nil},
		{"a retired pool", func(n *net) {
			n.okErr(n.pool("A", "a", "p", "t1", 1, "t1"))
			n.okErr(n.assertAllow("B", "b", "t1", "t2"))
			n.okErr(n.retire("A", "a", "p"))
		}, nil, dataplane.ErrNotInForce},
		{"an orphaned pool", func(n *net) {
			n.okErr(n.grant("A", "a", "S", "s", caps("t1", op.ActPool), 1, term(5)))
			n.okErr(n.pool("S", "s", "p", "t1", 1, "t1"))
			n.okErr(n.assertAllow("B", "b", "t1", "t2"))
			n.okErr(n.revokeEra("A", "a", "s"))
		}, nil, dataplane.ErrNotInForce},
	} {
		t.Run(c.name, func(t *testing.T) {
			n := poolAccessNet(t)
			c.run(n)
			tb := access.NewBuilder().Build(n.s, n.now)
			p := n.fid("p")
			cfg, err := dataplane.BuildMember(n.s, tb, p, member, [32]byte{7})
			if !errors.Is(err, c.err) {
				t.Fatalf("got %v, want %v", err, c.err)
			}
			if err != nil {
				return
			}
			var got []state.FID
			for _, peer := range cfg.Peers {
				got = append(got, peer.Node)
				if n.s.Node(peer.Node).Personal || !tb.PoolLinked(p, peer.Node) {
					t.Fatalf("peer %d is personal or not linked", peer.Node)
				}
				want := dataplane.Address(n.s.Params().NetworkPrefix, n.s.Key(n.s.Node(peer.Node).Key).Raw())
				if f, slot, ok := cfg.Peer(&want); !ok || f != peer.Node || cfg.Peers[slot].Node != peer.Node || peer.WireGuard[0] == 0 {
					t.Fatalf("peer %d does not resolve", peer.Node)
				}
				if len(peer.Routes) != 0 {
					t.Fatal("a member has routes")
				}
			}
			var want []state.FID
			for _, name := range c.peers {
				want = append(want, n.fid(name))
			}
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Fatalf("peers %v, want %v", got, want)
			}
			addr := dataplane.MemberAddress(n.s.Params().NetworkPrefix, n.pub("p").Bytes, member)
			if cfg.Self != p || cfg.IPv6 != addr || cfg.HasIPv4 || cfg.WireGuard != ([32]byte{7}) || len(cfg.Members) != 0 || cfg.Count() != len(want) {
				t.Fatalf("member config %+v", cfg)
			}
		})
	}
	n := poolAccessNet(t)
	if _, err := dataplane.BuildMember(n.s, access.NewBuilder().Build(n.s, n.now), n.fid("n1"), member, [32]byte{7}); !errors.Is(err, dataplane.ErrNotPool) {
		t.Fatalf("a node built a member plan: %v", err)
	}
}

package dataplane

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"testing"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/state"
)

var net = params.ULA{0xfd, 1, 2, 3, 4, 5}

func TestMemberAddress(t *testing.T) {
	pool, member := []byte{1, 2, 3}, []byte{4, 5}
	sum := sha256.Sum256(append([]byte("writ/member-address\x00"), 1, 2, 3, 4, 5))
	got := MemberAddress(net, pool, member)
	if want := "fd0102030405" + hex.EncodeToString(sum[:10]); hex.EncodeToString(got[:]) != want {
		t.Fatalf("address %x, want %s", got, want)
	}
	if got == Address(net, append(pool, member...)) || got == MemberAddress(net, member, pool) {
		t.Fatal("a member address coincides with a node address or ignores the order of the keys")
	}
}

func at(n byte) [16]byte { return [16]byte{0xfd, 1, 2, 3, 4, 5, 15: n} }

func wg(n byte) [32]byte { return [32]byte{n} }

func member(key, w, a byte) Member {
	return Member{Pool: 40, Key: op.KeyID{key}, WireGuard: wg(w), IPv6: at(a), NotAfter: 9}
}

func nodes() *Config {
	c := &Config{Self: 1, IPv6: at(1), WireGuard: wg(1), Network: net, Peers: []Peer{
		{Node: 2, WireGuard: wg(2), IPv6: at(2), HasIPv4: true, IPv4: [4]byte{100, 64, 0, 2}},
		{Node: 3, WireGuard: wg(3), IPv6: at(3), Routes: []op.Prefix{{Addr: [16]byte{10}, Size: 4, Bits: 8}}},
	}}
	c.Index()
	return c
}

func TestWithMembers(t *testing.T) {
	for _, c := range []struct {
		name    string
		in      []Member
		kept    []Member
		refused []Member
	}{
		{"none", nil, []Member{}, nil},
		{"sorted by WireGuard key", []Member{member(1, 30, 30), member(2, 20, 20)}, []Member{member(2, 20, 20), member(1, 30, 30)}, nil},
		{"the node's own address", []Member{member(1, 20, 1)}, []Member{}, []Member{member(1, 20, 1)}},
		{"the node's own key", []Member{member(1, 1, 20)}, []Member{}, []Member{member(1, 1, 20)}},
		{"a peer's address", []Member{member(1, 20, 3), member(2, 21, 21)}, []Member{member(2, 21, 21)}, []Member{member(1, 20, 3)}},
		{"a peer's key", []Member{member(1, 2, 20)}, []Member{}, []Member{member(1, 2, 20)}},
		{"outside the network", []Member{{Pool: 40, WireGuard: wg(20), IPv6: [16]byte{0xfd, 9, 15: 20}}}, []Member{}, []Member{{Pool: 40, WireGuard: wg(20), IPv6: [16]byte{0xfd, 9, 15: 20}}}},
		{"another member's address", []Member{member(1, 20, 20), member(2, 21, 20)}, []Member{member(1, 20, 20)}, []Member{member(2, 21, 20)}},
		{"another member's key", []Member{member(1, 20, 20), member(2, 20, 21)}, []Member{member(1, 20, 20)}, []Member{member(2, 20, 21)}},
		{"another member's signing key", []Member{member(1, 20, 20), member(1, 21, 21)}, []Member{member(1, 20, 20)}, []Member{member(1, 21, 21)}},
		{"a refused member takes nothing", []Member{member(1, 2, 20), member(2, 21, 20)}, []Member{member(2, 21, 20)}, []Member{member(1, 2, 20)}},
	} {
		t.Run(c.name, func(t *testing.T) {
			base := nodes()
			got, refused := base.WithMembers(c.in)
			if !slices.Equal(got.Members, c.kept) || !slices.Equal(refused, c.refused) {
				t.Fatalf("kept %v refused %v", got.Members, refused)
			}
			if len(base.Members) != 0 || base.Count() != 2 {
				t.Fatal("WithMembers changed the config it was called on")
			}
			if got.Count() != 2+len(c.kept) || got.Nodes() != 2 {
				t.Fatalf("count %d nodes %d", got.Count(), got.Nodes())
			}
			for i, m := range got.Members {
				if f, slot, ok := got.Peer(&m.IPv6); !ok || f != 40 || slot != 2+i {
					t.Fatalf("member %d resolves to %d %d %v", i, f, slot, ok)
				}
				if _, _, ok := got.Via(&m.IPv6); ok {
					t.Fatal("a member is a gateway")
				}
			}
			for i, p := range got.Peers {
				if f, slot, ok := got.Peer(&p.IPv6); !ok || f != p.Node || slot != i {
					t.Fatalf("peer %d resolves to %d %d %v", p.Node, f, slot, ok)
				}
			}
			v4 := Mapped([4]byte{100, 64, 0, 2})
			if f, _, ok := got.Peer(&v4); !ok || f != 2 {
				t.Fatal("the IPv4 of a peer lost")
			}
			lan := [16]byte{10: 0xff, 11: 0xff, 12: 10, 15: 1}
			if f, slot, ok := got.Via(&lan); !ok || f != 3 || slot != 1 {
				t.Fatal("the route of a peer lost")
			}
		})
	}
}

func TestWithMembersAgain(t *testing.T) {
	c, _ := nodes().WithMembers([]Member{member(1, 20, 20), member(2, 21, 21)})
	again, refused := c.WithMembers([]Member{member(2, 21, 21), member(3, 22, 22)})
	if len(refused) != 0 || len(again.Members) != 2 || again.Members[0].Key != (op.KeyID{2}) {
		t.Fatalf("a standing member refused on the next build: %v %v", again.Members, refused)
	}
	gone := at(20)
	if _, _, ok := again.Peer(&gone); ok {
		t.Fatal("a member that left still resolves")
	}
}

func TestPeersWithoutMembersUnchanged(t *testing.T) {
	c := nodes()
	with, _ := c.WithMembers([]Member{member(1, 20, 20)})
	if !slices.EqualFunc(c.Peers, with.Peers, func(a, b Peer) bool { return a.Node == b.Node && a.IPv6 == b.IPv6 }) {
		t.Fatal("members changed the node peers")
	}
	for _, p := range with.Peers {
		if p.Node == state.FID(40) {
			t.Fatal("a member among the node peers")
		}
	}
}

func TestMemberLookupDoesNotAllocate(t *testing.T) {
	c, _ := nodes().WithMembers([]Member{member(1, 20, 20)})
	a := at(20)
	if n := testing.AllocsPerRun(100, func() { c.Peer(&a) }); n != 0 {
		t.Fatalf("%v allocations", n)
	}
}

func TestWithMembersRefusesANodeAddressWhenIndexedWithMembers(t *testing.T) {
	c := &Config{Self: 1, IPv6: at(1), WireGuard: wg(1), Network: net}
	for n := byte(2); n < 40; n++ {
		c.Peers = append(c.Peers, Peer{Node: state.FID(n), WireGuard: wg(n), IPv6: at(n)})
	}
	for v := byte(2); v < 40; v++ {
		pre := *c
		pre.Peers = slices.Clone(c.Peers)
		pre.Members = []Member{member(1, 200, v)}
		pre.Index()
		got, refused := pre.WithMembers(pre.Members)
		if len(refused) != 1 || len(got.Members) != 0 {
			t.Fatalf("a member with the address of node %d: kept %v", v, got.Members)
		}
		if node, slot, ok := got.Peer(&[16]byte{0xfd, 1, 2, 3, 4, 5, 15: v}); !ok || node != state.FID(v) || slot >= len(got.Peers) {
			t.Fatalf("node %d resolves to %d slot %d", v, node, slot)
		}
	}
}

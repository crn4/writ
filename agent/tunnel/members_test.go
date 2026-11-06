package tunnel

import (
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

const pool state.FID = 20

var network = [6]byte{0xfd, 1, 2, 3, 4, 5}

func memberOf(n *node) dataplane.Member {
	return dataplane.Member{Pool: pool, Key: op.KeyID{byte(n.id)}, WireGuard: n.pub, IPv6: addr(n.id), NotAfter: 1}
}

func withMembers(c *dataplane.Config, ms ...*node) *dataplane.Config {
	c.Network = network
	for _, m := range ms {
		c.Members = append(c.Members, memberOf(m))
	}
	c.Index()
	return c
}

func asMember(t *testing.T, m *node, nodes ...*node) {
	t.Helper()
	c := plan(m, nodes...)
	c.Self = pool
	c.Index()
	if err := m.tun.Apply(c, policy{{pool, 1, tcp, 22}: true}); err != nil {
		t.Fatal(err)
	}
}

func TestMembers(t *testing.T) {
	e := ends{}
	me, n2 := newNode(t, 1, newFilter(t), e), newNode(t, 2, newFilter(t), e)
	ma, mb, mc := newNode(t, 10, newFilter(t), e), newNode(t, 11, newFilter(t), e), newNode(t, 12, newFilter(t), e)
	pol := policy{{pool, 1, tcp, 22}: true, {1, 2, tcp, 443}: true, {1, pool, tcp, 80}: true}
	apply := func(c *dataplane.Config) {
		t.Helper()
		if err := me.tun.Apply(c, pol); err != nil {
			t.Fatal(err)
		}
	}
	if err := n2.tun.Apply(plan(n2, me), pol); err != nil {
		t.Fatal(err)
	}
	for _, m := range []*node{ma, mb, mc} {
		asMember(t, m, me)
	}
	apply(withMembers(plan(me, n2), ma, mb))
	installed(t, me, n2, ma, mb)
	if a := allowedOf(t, me, ma); len(a) != 1 || a[0] != ip(ma.id).String()+"/128" {
		t.Fatalf("member allowed IPs %v", a)
	}
	serve(t, me, 22)
	serve(t, n2, 443)
	serve(t, ma, 80)
	held, err := dial(ma, me, 22, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	if !echoes(held) || !reaches(t, mb, me, 22) || !reaches(t, me, n2, 443) {
		t.Fatal("permitted flows refused")
	}
	if !refused(t, me, ma, 80) || !refused(t, mc, me, 22) {
		t.Fatal("a flow towards a member or from a member not installed opened")
	}
	stats, err := me.tun.MemberStats(nil)
	if err != nil || len(stats) != 2 || stats[0].Last.IsZero() || stats[1].Last.IsZero() {
		t.Fatalf("member stats %+v %v", stats, err)
	}
	endpoint := stats[0].Endpoint
	if err := me.tun.SetEndpoint(&stats[0].WireGuard, "127.0.0.1:9"); err != nil {
		t.Fatal(err)
	}
	again, _ := me.tun.MemberStats(nil)
	if i := slices.IndexFunc(again, func(s Stat) bool { return s.WireGuard == stats[0].WireGuard }); i < 0 || again[i].Endpoint != endpoint {
		t.Fatal("SetEndpoint moved a member")
	}

	bad := errors.New("refused by the device")
	set := me.tun.set
	me.tun.set = func(s string) error {
		if strings.Contains(s, hex.EncodeToString(mc.pub[:])) {
			set(s)
			return bad
		}
		return set(s)
	}
	apply(withMembers(plan(me, n2), ma, mc))
	installed(t, me, n2, ma)
	if r := me.tun.Refused(); len(r) != 1 || r[0].WireGuard != mc.pub {
		t.Fatalf("refused %v", r)
	}
	if !echoes(held) || !reaches(t, me, n2, 443) {
		t.Fatal("a refused member broke the node or another member")
	}
	if !refused(t, mb, me, 22) || !refused(t, mc, me, 22) {
		t.Fatal("a removed or refused member reached the node")
	}

	clash := withMembers(plan(me, n2), ma)
	clash.Members = append(clash.Members, dataplane.Member{Pool: pool, Key: op.KeyID{99}, WireGuard: n2.pub, IPv6: addr(13)})
	clash.Index()
	apply(clash)
	installed(t, me, n2, ma)
	if r := me.tun.Refused(); len(r) != 1 || r[0].WireGuard != n2.pub {
		t.Fatalf("refused %v", r)
	}
	if !reaches(t, me, n2, 443) || !echoes(held) {
		t.Fatal("a member with a node's key broke the node")
	}

	moved := withMembers(plan(me, n2), ma)
	moved.Members[0].IPv6 = addr(14)
	moved.Index()
	apply(moved)
	if a := allowedOf(t, me, ma); len(a) != 1 || a[0] != ip(14).String()+"/128" {
		t.Fatalf("moved member allowed IPs %v", a)
	}
	if echoes(held) {
		t.Fatal("a member's flow survived its address change")
	}
	apply(withMembers(plan(me, n2)))
	installed(t, me, n2)
	if stats, err := me.tun.MemberStats(nil); err != nil || len(stats) != 0 {
		t.Fatalf("member stats after removal %+v %v", stats, err)
	}
}

func allowedOf(t *testing.T, n, of *node) []string {
	t.Helper()
	get, err := n.tun.dev.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	in := false
	for line := range strings.Lines(get) {
		k, v, _ := strings.Cut(strings.TrimSpace(line), "=")
		switch {
		case k == "public_key":
			in = v == hex.EncodeToString(of.pub[:])
		case k == "allowed_ip" && in:
			out = append(out, v)
		}
	}
	return out
}

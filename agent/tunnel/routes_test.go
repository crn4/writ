package tunnel

import (
	"encoding/hex"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/crn4/writ/agent/routes"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/filter"
	"github.com/crn4/writ/op"
)

type watched struct {
	open
	tun    **Tunnel
	t      *testing.T
	checks int
	prev   map[string][]string
}

func allowed(t *testing.T, tn *Tunnel) map[string][]string {
	get, err := tn.dev.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	out, key := map[string][]string{}, ""
	for line := range strings.Lines(get) {
		line = strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(line, "public_key="); ok {
			key = v
			out[key] = nil
		}
		if v, ok := strings.CutPrefix(line, "allowed_ip="); ok {
			out[key] = append(out[key], v)
		}
	}
	return out
}

func (w *watched) Swap(v *filter.View) {
	if v == nil || *w.tun == nil {
		w.prev = nil
		return
	}
	c := v.Peers.(*dataplane.Config)
	named := map[string][]string{}
	for _, p := range c.Peers {
		k := hex.EncodeToString(p.WireGuard[:])
		named[k] = append(named[k], netip.PrefixFrom(netip.AddrFrom16(p.IPv6), 128).String())
		for _, r := range p.Routes {
			named[k] = append(named[k], dataplane.NetPrefix(r).String())
		}
	}
	for k, ips := range allowed(w.t, *w.tun) {
		for _, ip := range ips {
			if !slices.Contains(named[k], ip) || !slices.Contains(w.prev[k], ip) {
				w.t.Errorf("at the view change WireGuard routes %s to %s…, which the old or the new view does not name", ip, k[:8])
			}
		}
	}
	w.prev = named
	w.checks++
}

func pfx(s string) op.Prefix {
	p, err := routes.ParsePrefix(s)
	if err != nil {
		panic(err)
	}
	return p
}

func routedPlan(self *node, peers []*node, routed map[*node][]string) *dataplane.Config {
	c := plan(self, peers...)
	for i := range c.Peers {
		for _, p := range peers {
			if p.id == c.Peers[i].Node {
				for _, r := range routed[p] {
					c.Peers[i].Routes = append(c.Peers[i].Routes, pfx(r))
				}
			}
		}
	}
	c.Index()
	return c
}

func TestRoutedAllowedIPsOrder(t *testing.T) {
	e := ends{}
	var tn *Tunnel
	w := &watched{tun: &tn, t: t}
	me := newNode(t, 1, w, e)
	tn = me.tun
	a, b, c := newNode(t, 2, open{}, e), newNode(t, 3, open{}, e), newNode(t, 4, open{}, e)
	peers := []*node{a, b, c}
	steps := []map[*node][]string{
		{a: {"10.1.0.0/16"}, c: {"10.2.0.0/16"}},
		{a: {"10.2.0.0/16"}, b: {"10.1.0.0/16"}},
		{a: {"10.2.0.0/16"}, b: {"10.1.0.0/16"}},
		{b: {"10.1.0.0/16", "10.3.0.0/16"}, c: {"10.2.0.0/16"}},
		{},
	}
	for i, s := range steps {
		cfg := routedPlan(me, peers, s)
		if err := me.tun.Apply(cfg, policy{}); err != nil {
			t.Fatal(err)
		}
		got := allowed(t, me.tun)
		for _, p := range peers {
			want := []string{netip.PrefixFrom(ip(p.id), 128).String()}
			want = append(want, s[p]...)
			have := got[hex.EncodeToString(p.pub[:])]
			slices.Sort(want)
			slices.Sort(have)
			if !slices.Equal(have, want) {
				t.Fatalf("step %d, peer %d: allowed %v, want %v", i, p.id, have, want)
			}
		}
	}
	if w.checks != len(steps) {
		t.Fatalf("%d view changes checked, want %d", w.checks, len(steps))
	}
}

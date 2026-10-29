package dataplane

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"errors"
	"slices"

	"github.com/crn4/writ/access"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/prefix"
	"github.com/crn4/writ/state"
)

var ErrNotInForce = errors.New("dataplane: the node is not in force")

const addressDomain = "writ/address\x00"

type Peer struct {
	Node      state.FID
	WireGuard [32]byte
	IPv6      [16]byte
	HasIPv4   bool
	IPv4      [4]byte
	Routes    []op.Prefix
}

type entry struct {
	addr [16]byte
	node state.FID
	slot int
}

type Config struct {
	Self    state.FID
	IPv6    [16]byte
	HasIPv4 bool
	IPv4    [4]byte
	Peers   []Peer
	Network params.ULA
	byAddr  []entry
	via     *prefix.Trie
}

func Address(prefix params.ULA, nodeKey []byte) [16]byte {
	var a [16]byte
	copy(a[:], prefix[:])
	h := sha256.New()
	h.Write([]byte(addressDomain))
	h.Write(nodeKey)
	var sum [sha256.Size]byte
	copy(a[len(prefix):], h.Sum(sum[:0]))
	return a
}

func Mapped(v4 [4]byte) [16]byte {
	return [16]byte{10: 0xff, 11: 0xff, 12: v4[0], 13: v4[1], 14: v4[2], 15: v4[3]}
}

func Build(s *state.State, t *access.Table, self state.FID, choice []Choice) (*Config, error) {
	if !t.InForce(self) {
		return nil, ErrNotInForce
	}
	prefix := s.Params().NetworkPrefix
	n := s.Node(self)
	c := &Config{Self: self, Network: prefix, IPv6: Address(prefix, s.Key(n.Key).Raw()), HasIPv4: n.HasIPv4, IPv4: n.IPv4}
	peer := make([]bool, s.Facts())
	rules := t.Rules(self)
	for i := range rules {
		r := &rules[i]
		for _, src := range t.Sources(r) {
			if t.InForce(src) && t.From(r, src) {
				peer[src] = true
			}
		}
	}
	for i := range peer {
		f := state.FID(i)
		if peer[f] || f == self || !t.InForce(f) {
			continue
		}
		rules := t.Rules(f)
		for j := range rules {
			if t.From(&rules[j], self) {
				peer[f] = true
				break
			}
		}
	}
	for i, ok := range peer {
		f := state.FID(i)
		if !ok || f == self {
			continue
		}
		pn := s.Node(f)
		p := Peer{Node: f, IPv6: Address(prefix, s.Key(pn.Key).Raw()), HasIPv4: pn.HasIPv4, IPv4: pn.IPv4}
		copy(p.WireGuard[:], s.Key(pn.WireGuard).Raw())
		c.Peers = append(c.Peers, p)
	}
	c.sort()
	if err := c.route(s, t, choice); err != nil {
		return nil, err
	}
	c.index()
	return c, nil
}

func (c *Config) Index() {
	c.sort()
	c.index()
}

func (c *Config) sort() {
	slices.SortFunc(c.Peers, func(a, b Peer) int { return cmp.Compare(a.Node, b.Node) })
}

func (c *Config) index() {
	c.via = prefix.New()
	routed := false
	for j := range c.Peers {
		for _, p := range c.Peers[j].Routes {
			c.via.Insert(p, int32(j))
			routed = true
		}
	}
	if routed {
		net := network(c.Network)
		for _, p := range excluded(&net) {
			c.via.Insert(p, sentinel)
		}
	}
	n := len(c.Peers)
	for i := range c.Peers {
		if c.Peers[i].HasIPv4 {
			n++
		}
	}
	c.byAddr = make([]entry, 0, n)
	for i := range c.Peers {
		p := &c.Peers[i]
		c.byAddr = append(c.byAddr, entry{p.IPv6, p.Node, i})
		if p.HasIPv4 {
			c.byAddr = append(c.byAddr, entry{Mapped(p.IPv4), p.Node, i})
		}
	}
	slices.SortFunc(c.byAddr, func(a, b entry) int { return bytes.Compare(a.addr[:], b.addr[:]) })
}

func (c *Config) Lookup(addr *[16]byte) (state.FID, bool) {
	f, _, ok := c.Peer(addr)
	return f, ok
}

func (c *Config) Count() int { return len(c.Peers) }

func (c *Config) Peer(addr *[16]byte) (state.FID, int, bool) {
	lo, hi := 0, len(c.byAddr)
	for lo < hi {
		m := int(uint(lo+hi) >> 1)
		if bytes.Compare(c.byAddr[m].addr[:], addr[:]) < 0 {
			lo = m + 1
		} else {
			hi = m
		}
	}
	if lo == len(c.byAddr) || c.byAddr[lo].addr != *addr {
		return 0, 0, false
	}
	return c.byAddr[lo].node, c.byAddr[lo].slot, true
}

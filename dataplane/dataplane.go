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

var (
	ErrNotInForce = errors.New("dataplane: the node is not in force")
	ErrNotPool    = errors.New("dataplane: not a pool")
)

const (
	addressDomain = "writ/address\x00"
	memberDomain  = "writ/member-address\x00"
)

type Peer struct {
	Node      state.FID
	WireGuard [32]byte
	IPv6      [16]byte
	HasIPv4   bool
	IPv4      [4]byte
	Routes    []op.Prefix
}

type Member struct {
	Pool      state.FID
	Key       op.KeyID
	WireGuard [32]byte
	IPv6      [16]byte
	NotAfter  uint64
}

type entry struct {
	addr [16]byte
	node state.FID
	slot int
}

type Config struct {
	Self      state.FID
	IPv6      [16]byte
	HasIPv4   bool
	IPv4      [4]byte
	WireGuard [32]byte
	Peers     []Peer
	Members   []Member
	Network   params.ULA
	byAddr    []entry
	via       *prefix.Trie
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

func MemberAddress(prefix params.ULA, poolKey, memberKey []byte) [16]byte {
	var a [16]byte
	copy(a[:], prefix[:])
	h := sha256.New()
	h.Write([]byte(memberDomain))
	h.Write(poolKey)
	h.Write(memberKey)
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
	copy(c.WireGuard[:], s.Key(n.WireGuard).Raw())
	peer := make([]bool, s.FactCount())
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
		c.addPeer(s, f)
	}
	c.sort()
	if err := c.route(s, t, choice); err != nil {
		return nil, err
	}
	c.index()
	return c, nil
}

func (c *Config) addPeer(s *state.State, f state.FID) {
	pn := s.Node(f)
	c.Peers = append(c.Peers, Peer{Node: f, IPv6: Address(c.Network, s.Key(pn.Key).Raw()), HasIPv4: pn.HasIPv4, IPv4: pn.IPv4})
	copy(c.Peers[len(c.Peers)-1].WireGuard[:], s.Key(pn.WireGuard).Raw())
}

func BuildMember(s *state.State, t *access.Table, pool state.FID, memberKey []byte, wg [32]byte) (*Config, error) {
	if int(pool) >= s.FactCount() || s.Fact(pool).Kind != state.FactPool {
		return nil, ErrNotPool
	}
	if !s.HolderInForce(pool, t.Time()) {
		return nil, ErrNotInForce
	}
	prefix := s.Params().NetworkPrefix
	c := &Config{Self: pool, Network: prefix, IPv6: MemberAddress(prefix, s.Key(s.Pool(pool).Key).Raw(), memberKey), WireGuard: wg}
	for i := range s.FactCount() {
		f := state.FID(i)
		if !t.PoolLinked(pool, f) || s.Node(f).Personal {
			continue
		}
		c.addPeer(s, f)
	}
	c.index()
	return c, nil
}

func (c *Config) WithMembers(ms []Member) (*Config, []Member) {
	base := *c
	base.Members = nil
	base.addresses()
	n := *c
	n.Members = make([]Member, 0, len(ms))
	keys := make([][32]byte, len(c.Peers))
	for i := range c.Peers {
		keys[i] = c.Peers[i].WireGuard
	}
	slices.SortFunc(keys, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
	var refused []Member
	for i := range ms {
		if base.taken(&ms[i], keys, n.Members) {
			refused = append(refused, ms[i])
			continue
		}
		n.Members = append(n.Members, ms[i])
	}
	n.sortMembers()
	n.addresses()
	return &n, refused
}

func (c *Config) taken(m *Member, keys [][32]byte, accepted []Member) bool {
	if [6]byte(m.IPv6[:6]) != c.Network || m.IPv6 == c.IPv6 || m.WireGuard == c.WireGuard {
		return true
	}
	if _, _, ok := c.Peer(&m.IPv6); ok {
		return true
	}
	if _, ok := slices.BinarySearchFunc(keys, m.WireGuard, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) }); ok {
		return true
	}
	for i := range accepted {
		a := &accepted[i]
		if a.IPv6 == m.IPv6 || a.WireGuard == m.WireGuard || a.Key == m.Key {
			return true
		}
	}
	return false
}

func (c *Config) sortMembers() {
	slices.SortFunc(c.Members, func(a, b Member) int { return bytes.Compare(a.WireGuard[:], b.WireGuard[:]) })
}

func (c *Config) Index() {
	c.sort()
	c.sortMembers()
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
	c.addresses()
}

func (c *Config) addresses() {
	n := len(c.Peers) + len(c.Members)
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
	for i := range c.Members {
		m := &c.Members[i]
		c.byAddr = append(c.byAddr, entry{m.IPv6, m.Pool, len(c.Peers) + i})
	}
	slices.SortFunc(c.byAddr, func(a, b entry) int { return bytes.Compare(a.addr[:], b.addr[:]) })
}

func (c *Config) Lookup(addr *[16]byte) (state.FID, bool) {
	f, _, ok := c.Peer(addr)
	return f, ok
}

func (c *Config) Count() int { return len(c.Peers) + len(c.Members) }

func (c *Config) Nodes() int { return len(c.Peers) }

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

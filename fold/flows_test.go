package fold

import (
	"bytes"
	"fmt"
	"net/netip"

	"github.com/crn4/writ/access"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

type flowKey struct {
	src, dst, allow state.FID
	prefix          netip.Prefix
	ports           string
}

func (k flowKey) String() string {
	s := fmt.Sprintf("flow %d -> %d by allow %d on %s", k.src, k.dst, k.allow, k.ports)
	if k.prefix.IsValid() {
		s += " via " + k.prefix.String()
	}
	return s
}

func tableFlows(tb *access.Table, s *state.State) map[flowKey]bool {
	out := map[flowKey]bool{}
	for i := range s.FactCount() {
		rules := tb.Rules(state.FID(i))
		for j := range rules {
			r := &rules[j]
			ports := fmt.Sprint(tb.Ports(r))
			for _, src := range tb.Sources(r) {
				if !tb.From(r, src) {
					continue
				}
				if !tb.Gateway(r) {
					out[flowKey{src: src, dst: r.Dst, allow: r.Allow, ports: ports}] = true
				}
				for _, p := range tb.Prefixes(r) {
					out[flowKey{src, r.Dst, r.Allow, netPrefix(p), ports}] = true
				}
			}
		}
	}
	return out
}

func netPrefix(p op.Prefix) netip.Prefix {
	var a netip.Addr
	if p.Size == 4 {
		a = netip.AddrFrom4([4]byte(p.Addr[:4]))
	} else {
		a = netip.AddrFrom16(p.Addr)
	}
	return netip.PrefixFrom(a, int(p.Bits))
}

func signedBy(s *state.State, f state.FID) []state.KID {
	return append(eraSigners(s, s.Fact(f).Basis), s.Fact(f).Author)
}

func clean(s *state.State, f state.FID) bool {
	for _, k := range signedBy(s, f) {
		if revoked(s, k) {
			return false
		}
	}
	return true
}

type reference struct {
	s       *state.State
	t       uint64
	onlyCln bool
}

func (r reference) holds(f state.FID) bool {
	return inForce(r.s, f, r.t) && (!r.onlyCln || clean(r.s, f))
}

func (r reference) hasTag(node state.FID, end state.TagEnd) bool {
	if end.User {
		if r.s.Fact(node).Kind != state.FactNode {
			return false
		}
		n := r.s.Node(node)
		return n.Personal && n.Subject == end.Subject
	}
	for i := range r.s.FactCount() {
		f := state.FID(i)
		if r.s.Fact(f).Kind == state.FactTag && r.s.Attached(f).Node == node && r.holds(f) &&
			bytes.Equal(r.s.Bytes(r.s.Attached(f).Path), r.s.Bytes(end.Path)) {
			return true
		}
	}
	return false
}

func (r reference) routed(node state.FID) []netip.Prefix {
	var out []netip.Prefix
	for i := range r.s.FactCount() {
		f := state.FID(i)
		if r.s.Fact(f).Kind != state.FactRoute || r.s.Attached(f).Node != node || !r.holds(f) {
			continue
		}
		ps, _ := op.ParsePrefixes(r.s.Bytes(r.s.Attached(f).Prefixes))
		for c := ps.Cursor(); c.Next(); {
			out = append(out, netPrefix(c.Prefix()))
		}
	}
	return out
}

func (r reference) flows() map[flowKey]bool {
	s := r.s
	out := map[flowKey]bool{}
	var nodes, holders []state.FID
	for i := range s.FactCount() {
		f := state.FID(i)
		if !s.IsHolder(f) || !r.holds(f) {
			continue
		}
		holders = append(holders, f)
		if s.Fact(f).Kind == state.FactNode {
			nodes = append(nodes, f)
		}
	}
	for i := range s.FactCount() {
		al := state.FID(i)
		if s.Fact(al).Kind != state.FactAllow || !r.holds(al) {
			continue
		}
		a := s.Allow(al)
		allowed, _ := op.ParsePrefixes(s.Bytes(a.Prefixes))
		ranges, _ := op.ParsePortRanges(s.Bytes(a.Ports))
		var list []op.PortRange
		for c := ranges.Cursor(); c.Next(); {
			list = append(list, c.PortRange())
		}
		ports := fmt.Sprint(list)
		for _, dst := range nodes {
			n := s.Node(dst)
			if n.Personal && s.Fact(al).Author != n.Subject || !r.hasTag(dst, a.Destination) {
				continue
			}
			if n.Personal && allowed.Len() > 0 && (!a.Source.User || a.Source.Subject != n.Subject) {
				continue
			}
			for _, src := range holders {
				if src == dst || n.Personal && s.Fact(src).Kind == state.FactPool || !r.hasTag(src, a.Source) {
					continue
				}
				if allowed.Len() == 0 {
					out[flowKey{src: src, dst: dst, allow: al, ports: ports}] = true
					continue
				}
				for _, rp := range r.routed(dst) {
					for c := allowed.Cursor(); c.Next(); {
						ap := netPrefix(c.Prefix())
						if !rp.Overlaps(ap) {
							continue
						}
						p := rp
						if ap.Bits() > rp.Bits() {
							p = ap
						}
						out[flowKey{src, dst, al, p, ports}] = true
					}
				}
			}
		}
	}
	return out
}

func sameFlows(a, b map[flowKey]bool) (flowKey, bool) {
	for k := range a {
		if !b[k] {
			return k, false
		}
	}
	for k := range b {
		if !a[k] {
			return k, false
		}
	}
	return flowKey{}, true
}

func tableShape(tb *access.Table, s *state.State) error {
	for i := range s.FactCount() {
		rules := tb.Rules(state.FID(i))
		seen := map[state.FID]bool{}
		for j := range rules {
			r := &rules[j]
			if r.Dst != state.FID(i) || seen[r.Allow] {
				return fmt.Errorf("node %d: rule %d of allow %d repeated or misplaced", i, j, r.Allow)
			}
			seen[r.Allow] = true
			srcs := tb.Sources(r)
			for k := 1; k < len(srcs); k++ {
				if srcs[k] <= srcs[k-1] {
					return fmt.Errorf("allow %d: sources not strictly ascending", r.Allow)
				}
			}
		}
	}
	return nil
}

func invFlows(s *state.State, t uint64, tb *access.Table) (map[flowKey]bool, error) {
	if err := tableShape(tb, s); err != nil {
		return nil, err
	}
	got := tableFlows(tb, s)
	want := reference{s: s, t: t}.flows()
	if k, ok := sameFlows(got, want); !ok {
		return nil, fmt.Errorf("%v: access table and the access rule disagree", k)
	}
	if k, ok := sameFlows(want, reference{s: s, t: t, onlyCln: true}.flows()); !ok {
		return nil, fmt.Errorf("%v rests on a revoked subject", k)
	}
	for k := range got {
		if !holderInForce(s, k.src, t) || s.Fact(k.dst).Kind != state.FactNode || !nodeInForce(s, k.dst, t) {
			return nil, fmt.Errorf("flow %d -> %d has a holder out of force or a pool as its destination", k.src, k.dst)
		}
		if s.Fact(k.src).Kind == state.FactPool && s.Node(k.dst).Personal {
			return nil, fmt.Errorf("flow from pool %d to personal device %d", k.src, k.dst)
		}
		if n := s.Node(k.dst); n.Personal && s.Fact(k.allow).Author != n.Subject {
			return nil, fmt.Errorf("flow to personal device %d by allow of subject %d", k.dst, s.Fact(k.allow).Author)
		}
		if n, src := s.Node(k.dst), s.Allow(k.allow).Source; n.Personal && k.prefix.IsValid() && (!src.User || src.Subject != n.Subject) {
			return nil, fmt.Errorf("flow behind personal device %d from a source other than its owner's devices", k.dst)
		}
	}
	return got, nil
}

func invAntitone(prev, cur map[flowKey]bool) error {
	for k := range cur {
		if !prev[k] {
			return fmt.Errorf("a narrowing added %v", k)
		}
	}
	return nil
}

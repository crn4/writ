package cli

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/crn4/writ/authz"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/optext"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/state"
)

const gatewayUsage = `writ gateway publish -as NAME [-era REF] [-yes]   (on the gateway Mac: a Route with the networks and DNS servers of its VPN)`

var (
	ErrNoSystem   = errors.New("gateway publish reads this Mac's routes and resolvers: macOS only")
	errNoAgent    = errors.New("gateway publish: the local agent status names no node of this network")
	errNoNetworks = errors.New("gateway publish: no networks through a VPN interface")
)

type System interface {
	Command(name string, args ...string) ([]byte, error)
	AgentStatus() ([]byte, error)
}

type vpnRoute struct {
	Prefix netip.Prefix
	Ifc    string
}

type resolver struct {
	Domain  string
	Servers []netip.Addr
	Port    int
	Ifc     string
}

type proposal struct {
	Routes  []vpnRoute
	DNS     []netip.Addr
	Dropped []netip.Addr
}

func (e *Env) gateway(args []string) error {
	if len(args) == 0 || args[0] != "publish" {
		fmt.Fprintln(e.Out, gatewayUsage)
		return ErrUsage
	}
	fs := newFlags("gateway publish")
	as := fs.String("as", "", "the owner's key name")
	era := fs.String("era", "", "era of the owner; by default its live era with route-own")
	yes := fs.Bool("yes", false, "queue without asking")
	if err := parseFlags(fs, args[1:]); err != nil {
		return err
	}
	if e.System == nil {
		return ErrNoSystem
	}
	l, err := e.ledger()
	if err != nil {
		return err
	}
	s := l.State()
	raw, err := e.System.AgentStatus()
	if err != nil {
		return fmt.Errorf("gateway publish: the local agent status: %w", err)
	}
	node, addr, err := statusNode(s, raw)
	if err != nil {
		return err
	}
	if !s.NodeInForce(node, e.chainTime(l)) {
		return fmt.Errorf("gateway publish: this Mac's node is not in force")
	}
	out := map[string][]byte{}
	for _, c := range [][]string{{"/usr/sbin/netstat", "-rn", "-f", "inet"}, {"/sbin/ifconfig"}, {"/usr/sbin/scutil", "--dns"}} {
		if out[c[0]], err = e.System.Command(c[0], c[1:]...); err != nil {
			return fmt.Errorf("gateway publish: %s: %w", c[0], err)
		}
	}
	own := tunnelOf(parseIfconfig(out["/sbin/ifconfig"]), addr)
	p := propose(parseNetstat(out["/usr/sbin/netstat"]), own, parseScutil(out["/usr/sbin/scutil"]), s.Params().NetworkPrefix)
	if len(p.Routes) == 0 {
		return errNoNetworks
	}
	f := op.Fact{Kind: op.FactRoute, Node: factRef(s, node)}
	if f.Prefixes, f.DNS, err = p.fact(); err != nil {
		return err
	}
	fmt.Fprintf(e.Out, "this Mac: node %s, writ's tunnel %s\nnetworks through the VPN:\n", optext.FactRef(f.Node, e.nameOf), own)
	for _, r := range p.Routes {
		fmt.Fprintf(e.Out, "  %s via %s\n", r.Prefix, r.Ifc)
	}
	fmt.Fprintf(e.Out, "DNS servers inside them: %s\n", addrList(p.DNS))
	if len(p.Dropped) > 0 {
		fmt.Fprintf(e.Out, "DNS servers left out (outside these networks, or more than %d): %s\n", op.MaxDNS, addrList(p.Dropped))
	}
	same, old := e.routesOn(l, node, &f)
	if same {
		fmt.Fprintln(e.Out, "this Route is already in force on the node; nothing to do")
		return nil
	}
	if !*yes && !e.confirm("queue this Route?") {
		fmt.Fprintln(e.Out, "nothing queued")
		return nil
	}
	b := &builder{e: e, fs: fs, as: as, era: era, l: l}
	if err := b.header(); err != nil {
		return err
	}
	if !b.o.HasEra {
		if b.o.Era, err = routeOwnEra(s, b.o.Author, node, b.e.chainTime(l)); err != nil {
			return err
		}
		b.o.HasEra = true
	}
	b.assert(f)
	if err := b.queue(); err != nil {
		return err
	}
	if len(old) > 0 {
		fmt.Fprintf(e.Out, "after it is in force, retract the older Routes on this node: writ op retract -as %s -era %s -facts %s\n",
			*as, e.refString(b.o.Era.Author, b.o.Era.Counter), strings.Join(old, ","))
	}
	return nil
}

func (e *Env) confirm(q string) bool {
	fmt.Fprintf(e.Out, "%s [y/N] ", q)
	if e.In == nil {
		return false
	}
	line, _ := bufio.NewReader(e.In).ReadString('\n')
	a := strings.ToLower(strings.TrimSpace(line))
	return a == "y" || a == "yes"
}

func addrList(as []netip.Addr) string {
	if len(as) == 0 {
		return "none"
	}
	parts := make([]string, len(as))
	for i, a := range as {
		parts[i] = a.String()
	}
	return strings.Join(parts, ", ")
}

func (e *Env) routesOn(l *ledger.Ledger, node state.FID, want *op.Fact) (bool, []string) {
	s := l.State()
	var old []string
	for i := range s.FactCount() {
		f := state.FID(i)
		if s.Fact(f).Kind != state.FactRoute || s.Attached(f).Node != node || !s.FactInForce(f, e.chainTime(l)) {
			continue
		}
		if bytes.Equal(s.Bytes(s.Attached(f).Prefixes), want.Prefixes.Bytes()) && bytes.Equal(s.RouteDNS(f).Bytes(), want.DNS.Bytes()) {
			return true, nil
		}
		old = append(old, optext.FactRef(factRef(s, f), e.nameOf))
	}
	return false, old
}

func factRef(s *state.State, f state.FID) op.FactRef {
	fact := s.Fact(f)
	r := op.FactRef{Counter: fact.RefCounter, Index: fact.RefIndex}
	if fact.RefAuthor != state.NoKey {
		r.Author = s.Key(fact.RefAuthor).ID
	}
	return r
}

func routeOwnEra(s *state.State, author op.KeyID, node state.FID, t uint64) (op.EraRef, error) {
	k, ok := s.KeyByID(author)
	n := s.Node(node)
	if !ok || !n.Personal || n.Subject != k {
		return op.EraRef{}, fmt.Errorf("gateway publish: this Mac is not a personal device of the author; give -era")
	}
	for i := s.EraCount() - 1; i >= 0; i-- {
		e := state.EID(i)
		era := s.Era(e)
		if era.Subject != k || !s.Alive(e, t) {
			continue
		}
		caps, err := op.ParseCaps(s.EraCaps(e))
		if err != nil {
			continue
		}
		for c := caps.Cursor(); c.Next(); {
			if c.Cap().Action == op.ActRouteOwn {
				r := op.EraRef{Counter: era.RefCounter}
				if era.RefAuthor != state.NoKey {
					r.Author = s.Key(era.RefAuthor).ID
				}
				return r, nil
			}
		}
	}
	return op.EraRef{}, fmt.Errorf("gateway publish: the author has no live era with route-own")
}

func statusNode(s *state.State, raw []byte) (state.FID, netip.Addr, error) {
	var st struct {
		IPv6 string `json:"ipv6"`
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		return 0, netip.Addr{}, fmt.Errorf("gateway publish: the local agent status: %w", err)
	}
	a, err := netip.ParseAddr(st.IPv6)
	if err != nil || !a.Is6() {
		return 0, netip.Addr{}, errNoAgent
	}
	network := s.Params().NetworkPrefix
	for i := range s.FactCount() {
		f := state.FID(i)
		if s.Fact(f).Kind != state.FactNode {
			continue
		}
		if netip.AddrFrom16(dataplane.Address(network, s.Key(s.Node(f).Key).Raw())) == a {
			return f, a, nil
		}
	}
	return 0, netip.Addr{}, errNoAgent
}

func (p *proposal) fact() (op.Prefixes, op.Addresses, error) {
	ps := make([]op.Prefix, len(p.Routes))
	for i, r := range p.Routes {
		a := r.Prefix.Addr().As4()
		ps[i] = op.Prefix{Size: 4, Bits: uint8(r.Prefix.Bits())}
		copy(ps[i].Addr[:], a[:])
	}
	prefixes, err := op.NewPrefixes(ps...)
	if err != nil {
		return op.Prefixes{}, op.Addresses{}, err
	}
	as := make([]op.Address, len(p.DNS))
	for i, a := range p.DNS {
		as[i] = op.AddressOf(a)
	}
	dns, err := op.NewAddresses(as...)
	return prefixes, dns, err
}

func propose(routes []vpnRoute, own string, resolvers []resolver, network params.ULA) proposal {
	var p proposal
	for _, r := range routes {
		if !vpnName(r.Ifc) || r.Ifc == own || r.Prefix.Bits() == 0 {
			continue
		}
		pf := op.Prefix{Size: 4, Bits: uint8(r.Prefix.Bits())}
		a := r.Prefix.Addr().As4()
		copy(pf.Addr[:], a[:])
		if authz.ReservedRoute(must1(op.NewPrefixes(pf)), network) || holdsReserved(r.Prefix) {
			continue
		}
		p.Routes = append(p.Routes, r)
	}
	p.Routes = slices.DeleteFunc(p.Routes, func(r vpnRoute) bool {
		return slices.ContainsFunc(p.Routes, func(o vpnRoute) bool {
			return o.Prefix != r.Prefix && o.Prefix.Bits() <= r.Prefix.Bits() && o.Prefix.Contains(r.Prefix.Addr()) ||
				o.Prefix == r.Prefix && o.Ifc < r.Ifc
		})
	})
	slices.SortFunc(p.Routes, func(a, b vpnRoute) int { return a.Prefix.Addr().Compare(b.Prefix.Addr()) })
	p.Routes = slices.CompactFunc(p.Routes, func(a, b vpnRoute) bool { return a.Prefix == b.Prefix })
	prefixes, _, err := p.fact()
	if err != nil {
		p.Routes = nil
		return p
	}
	for _, r := range resolvers {
		if r.Port != 53 || r.Domain != "" && (r.Ifc == "" || r.Ifc == own || !vpnName(r.Ifc)) {
			continue
		}
		for _, a := range r.Servers {
			if slices.Contains(p.DNS, a) || slices.Contains(p.Dropped, a) {
				continue
			}
			one := must1(op.NewAddresses(op.AddressOf(a)))
			if !a.Is4() || len(p.DNS) == op.MaxDNS || !authz.RouteDNS(prefixes, one, network) || via(routes, a) != routeOf(p.Routes, a) {
				p.Dropped = append(p.Dropped, a)
				continue
			}
			p.DNS = append(p.DNS, a)
		}
	}
	p.Dropped = slices.DeleteFunc(p.Dropped, func(a netip.Addr) bool { return a.IsLoopback() })
	return p
}

func via(routes []vpnRoute, a netip.Addr) string {
	best, ifc := -1, ""
	for _, r := range routes {
		if r.Prefix.Contains(a) && r.Prefix.Bits() > best {
			best, ifc = r.Prefix.Bits(), r.Ifc
		}
	}
	return ifc
}

func routeOf(rs []vpnRoute, a netip.Addr) string {
	for _, r := range rs {
		if r.Prefix.Contains(a) {
			return r.Ifc
		}
	}
	return "-"
}

func holdsReserved(p netip.Prefix) bool {
	reserved, unroutable := op.Reserved(), op.Unroutable()
	for _, r := range append(reserved[:], unroutable[:]...) {
		if r.Size != 4 {
			continue
		}
		q := netip.PrefixFrom(netip.AddrFrom4([4]byte(r.Addr[:4])), int(r.Bits))
		if p.Overlaps(q) {
			return true
		}
	}
	return false
}

func must1[T any](v T, _ error) T { return v }

func vpnName(ifc string) bool {
	n, ok := strings.CutPrefix(ifc, "utun")
	if !ok || n == "" {
		return false
	}
	_, err := strconv.ParseUint(n, 10, 16)
	return err == nil
}

func parseNetstat(b []byte) []vpnRoute {
	var out []vpnRoute
	header := false
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) >= 4 && f[0] == "Destination" {
			header = true
			continue
		}
		if !header || len(f) < 4 {
			continue
		}
		flags, ifc := f[2], f[3]
		if strings.ContainsAny(flags, "WLm") {
			continue
		}
		p, ok := netstatPrefix(f[0], strings.Contains(flags, "H"))
		if !ok {
			continue
		}
		out = append(out, vpnRoute{Prefix: p, Ifc: ifc})
	}
	return out
}

func netstatPrefix(dst string, host bool) (netip.Prefix, bool) {
	if dst == "default" {
		return netip.PrefixFrom(netip.IPv4Unspecified(), 0), true
	}
	addr, bitsText, slash := strings.Cut(dst, "/")
	parts := strings.Split(addr, ".")
	if len(parts) > 4 {
		return netip.Prefix{}, false
	}
	var a [4]byte
	for i, part := range parts {
		v, err := strconv.ParseUint(part, 10, 8)
		if err != nil {
			return netip.Prefix{}, false
		}
		a[i] = byte(v)
	}
	bits := 8 * len(parts)
	if host {
		bits = 32
	}
	if slash {
		v, err := strconv.ParseUint(bitsText, 10, 8)
		if err != nil || v > 32 {
			return netip.Prefix{}, false
		}
		bits = int(v)
	}
	p := netip.PrefixFrom(netip.AddrFrom4(a), bits)
	return p, p.Masked() == p
}

func parseIfconfig(b []byte) map[string][]netip.Addr {
	out := map[string][]netip.Addr{}
	cur := ""
	for _, line := range strings.Split(string(b), "\n") {
		if line == "" {
			continue
		}
		if line[0] != ' ' && line[0] != '\t' {
			name, _, ok := strings.Cut(line, ":")
			if ok && !strings.ContainsAny(name, " \t") {
				cur = name
			}
			continue
		}
		f := strings.Fields(line)
		if cur == "" || len(f) < 2 || f[0] != "inet" && f[0] != "inet6" {
			continue
		}
		if a, err := netip.ParseAddr(f[1]); err == nil {
			out[cur] = append(out[cur], a)
		}
	}
	return out
}

func tunnelOf(ifcs map[string][]netip.Addr, addr netip.Addr) string {
	for name, as := range ifcs {
		if slices.Contains(as, addr) {
			return name
		}
	}
	return ""
}

func parseScutil(b []byte) []resolver {
	var out []resolver
	var cur *resolver
	for _, line := range strings.Split(string(b), "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "resolver #") {
			out = append(out, resolver{Port: 53})
			cur = &out[len(out)-1]
			continue
		}
		if cur == nil || t == "" {
			cur = nil
			continue
		}
		key, value, ok := strings.Cut(t, ":")
		if !ok {
			continue
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		switch {
		case key == "domain":
			cur.Domain = value
		case strings.HasPrefix(key, "nameserver["):
			if a, err := netip.ParseAddr(value); err == nil {
				cur.Servers = append(cur.Servers, a.Unmap())
			}
		case key == "port":
			cur.Port, _ = strconv.Atoi(value)
		case key == "if_index":
			if open, close := strings.IndexByte(value, '('), strings.IndexByte(value, ')'); open >= 0 && close > open {
				cur.Ifc = value[open+1 : close]
			}
		}
	}
	return out
}

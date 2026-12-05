package cli

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/crn4/writ/cli/gateway"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/optext"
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
	own := gateway.TunnelOf(gateway.ParseIfconfig(out["/sbin/ifconfig"]), addr)
	p := gateway.Propose(gateway.ParseNetstat(out["/usr/sbin/netstat"]), own, gateway.ParseScutil(out["/usr/sbin/scutil"]), s.Params().NetworkPrefix)
	if len(p.Routes) == 0 {
		return errNoNetworks
	}
	f := op.Fact{Kind: op.FactRoute, Node: factRef(s, node)}
	if f.Prefixes, f.DNS, err = p.Fact(); err != nil {
		return err
	}
	fmt.Fprintf(e.Out, "this Mac: node %s, writ's tunnel %s\nnetworks through the VPN:\n", optext.FactRef(f.Node, e.nameOf), own)
	for _, r := range p.Routes {
		fmt.Fprintf(e.Out, "  %s via %s\n", r.Prefix, r.Ifc)
	}
	fmt.Fprintf(e.Out, "DNS servers inside them: %s\n", addrList(p.DNS))
	if len(p.Dropped) > 0 {
		fmt.Fprintf(e.Out, "DNS servers left out (outside these networks, not reached through the VPN that offers them, routed through two interfaces at once, or more than %d): %s\n", op.MaxDNS, addrList(p.Dropped))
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

package cli

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/crn4/writ/draft"
	"github.com/crn4/writ/op"
)

func pathOf(p op.Path) string {
	var labels []string
	for c := p.Labels(); ; {
		l, ok := c.Next()
		if !ok {
			break
		}
		labels = append(labels, string(l))
	}
	return strings.Join(labels, "/")
}

func (e *Env) list(n int, item func(c *op.Cursor) string, l op.List) string {
	return e.joined(n, item, l, ",")
}

func (e *Env) joined(n int, item func(c *op.Cursor) string, l op.List, sep string) string {
	if l.Len() == 0 {
		return "none"
	}
	parts := make([]string, 0, n)
	for c := l.Cursor(); c.Next(); {
		parts = append(parts, item(&c))
	}
	return strings.Join(parts, sep)
}

func (e *Env) capsOf(cs op.Caps) string {
	return e.list(cs.Len(), func(c *op.Cursor) string {
		cp := c.Cap()
		name := ""
		for n, a := range actions {
			if a == cp.Action {
				name = n
			}
		}
		if cp.Area.Len() == 0 {
			return name
		}
		return name + ":" + e.joined(cp.Area.Len(), func(c *op.Cursor) string {
			a := c.AreaItem()
			if a.Subtree {
				return pathOf(a.Path) + "/*"
			}
			return pathOf(a.Path)
		}, cp.Area.List, "|")
	}, cs.List)
}

func (e *Env) pathsOf(ps op.Paths) string {
	return e.list(ps.Len(), func(c *op.Cursor) string { return pathOf(c.Path()) }, ps.List)
}

func (e *Env) tagOf(t op.Tag) string {
	if t.Kind == op.UserTag {
		return "@" + e.nameOf(t.Subject)
	}
	return pathOf(t.Path)
}

func (e *Env) factRefOf(r op.FactRef) string {
	return fmt.Sprintf("%s.%d", e.refString(r.Author, r.Counter), r.Index)
}

func prefixOf(p op.Prefix) string {
	var a netip.Addr
	if p.Size == 4 {
		a = netip.AddrFrom4([4]byte(p.Addr[:4]))
	} else {
		a = netip.AddrFrom16(p.Addr)
	}
	return netip.PrefixFrom(a, int(p.Bits)).String()
}

func (e *Env) prefixesOf(ps op.Prefixes) string {
	return e.list(ps.Len(), func(c *op.Cursor) string { return prefixOf(c.Prefix()) }, ps.List)
}

func (e *Env) portsOf(ps op.PortRanges) string {
	return e.list(ps.Len(), func(c *op.Cursor) string {
		r := c.PortRange()
		switch r.Proto {
		case op.ProtoTCP, op.ProtoUDP:
			name := map[uint8]string{op.ProtoTCP: "tcp", op.ProtoUDP: "udp"}[r.Proto]
			if r.Low == r.High {
				return fmt.Sprintf("%s:%d", name, r.Low)
			}
			return fmt.Sprintf("%s:%d-%d", name, r.Low, r.High)
		}
		return fmt.Sprint(r.Proto)
	}, ps.List)
}

func Describe(d *draft.Draft) string {
	e := &Env{names: map[op.KeyID]string{}}
	return e.describe(d)
}

func (e *Env) describe(d *draft.Draft) string {
	o := &d.Op
	var b strings.Builder
	fmt.Fprintf(&b, "%s by %s", opName(o.Kind), e.nameOf(o.Author))
	if o.HasEra {
		fmt.Fprintf(&b, " in era %s", e.refString(o.Era.Author, o.Era.Counter))
	}
	if !o.Kind.IsRevoke() {
		fmt.Fprintf(&b, ", counter %d", o.Counter)
	}
	fmt.Fprintf(&b, ", valid until %s, chain %s\n", stamp(o.NotAfter), string(o.ChainID))
	body := &o.Body
	line := func(format string, args ...any) { fmt.Fprintf(&b, "  "+format+"\n", args...) }
	switch o.Kind {
	case op.KindGrant:
		g := &body.Grant
		subject := e.nameOf(g.Subject.ID())
		if len(g.Label) > 0 {
			subject += " (new subject " + string(g.Label) + ")"
		}
		line("subject %s", subject)
		line("caps %s", e.capsOf(g.Caps))
		line("limits nodes %d, devices %d, facts %d; term %s", g.NodeLimit, g.DeviceLimit, g.FactLimit, stamp(g.Term))
		line("guards %s", e.list(g.Guards.Len(), func(c *op.Cursor) string { return e.nameOf(c.KeyID()) }, g.Guards.List))
	case op.KindExtend:
		line("era %s to term %s", e.refString(body.Extend.Era.Author, body.Extend.Era.Counter), stamp(body.Extend.Term))
	case op.KindRevokeEra:
		line("era %s", e.refString(body.RevokeEra.Era.Author, body.RevokeEra.Era.Counter))
	case op.KindRevokeSubject:
		line("subject %s", e.nameOf(body.RevokeSubject.Subject))
	case op.KindRotate:
		line("new key %s", e.nameOf(body.Rotate.New.ID()))
	case op.KindEnroll:
		en := &body.Enroll
		line("node %s named %s, WireGuard %x", e.nameOf(en.Node.ID()), string(en.Name), en.WireGuard[:])
		switch {
		case en.ByInvite:
			line("by invite")
		case en.Owner.Personal:
			line("personal device of %s", e.nameOf(en.Owner.Subject))
		default:
			line("area %s", pathOf(en.Owner.Area))
		}
		if en.Tags.Len() > 0 {
			line("tags %s", e.pathsOf(en.Tags))
		}
		if en.HasIPv4 {
			line("IPv4 %s", netip.AddrFrom4(en.IPv4))
		}
		if en.HasReplace {
			line("replaces %s, transfer of the name and address %v", e.factRefOf(en.Replace.Node), en.Replace.Transfer)
		}
	case op.KindInvite:
		v := &body.Invite
		line("invite key %s for area %s, tags %s", e.nameOf(v.Key.ID()), pathOf(v.Owner), e.pathsOf(v.Tags))
		line("%d enrollments until %s, node lifetime %ds", v.Enrollments, stamp(v.Expiry), v.NodeLifetime)
	case op.KindPool:
		v := &body.Pool
		line("pool key %s for area %s, tags %s", e.nameOf(v.Key.ID()), pathOf(v.Owner), e.pathsOf(v.Tags))
		line("%d members", v.MemberLimit)
	case op.KindAssert:
		f := &body.Assert.Fact
		switch f.Kind {
		case op.FactTag:
			line("tag %s on %s", pathOf(f.Tag), e.factRefOf(f.Node))
		case op.FactAllow:
			line("allow %s -> %s ports %s prefixes %s", e.tagOf(f.Source), e.tagOf(f.Destination), e.portsOf(f.Ports), e.prefixesOf(f.Prefixes))
		case op.FactRoute:
			line("route %s via %s", e.prefixesOf(f.Prefixes), e.factRefOf(f.Node))
		}
	case op.KindRetract:
		line("facts %s", e.list(body.Retract.Facts.Len(), func(c *op.Cursor) string { return e.factRefOf(c.FactRef()) }, body.Retract.Facts.List))
	case op.KindRetire:
		line("node or pool %s", e.factRefOf(body.Retire.Node))
	case op.KindAdopt:
		a := &body.Adopt
		line("eras %s", e.list(a.Eras.Len(), func(c *op.Cursor) string { r := c.EraRef(); return e.refString(r.Author, r.Counter) }, a.Eras.List))
		line("facts %s", e.list(a.Facts.Len(), func(c *op.Cursor) string { return e.factRefOf(c.FactRef()) }, a.Facts.List))
	case op.KindAnchorSet:
		s := &body.AnchorSet
		line("remove validators %s", e.list(s.Remove.Len(), func(c *op.Cursor) string { v := c.ValidatorKey(); return fmt.Sprintf("%x", v[:]) }, s.Remove.List))
		line("add %s", e.list(s.Add.Len(), func(c *op.Cursor) string {
			a := c.Anchor()
			return fmt.Sprintf("validator %x freshness %s", a.Validator[:], e.nameOf(a.Freshness.ID()))
		}, s.Add.List))
	case op.KindRootKeys:
		r := &body.RootKeys
		line("root keys %s, threshold %d", e.list(r.Keys.Len(), func(c *op.Cursor) string { k := c.PubKey(); return e.nameOf(k.ID()) }, r.Keys.List), r.Threshold)
	}
	return b.String()
}

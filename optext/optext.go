package optext

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/crn4/writ/op"
)

type namer func(op.KeyID) string

func Key(id op.KeyID) string {
	if id.IsRoot() {
		return "root"
	}
	return hex.EncodeToString(id[:])
}

var kindNames = [...]string{op.KindGrant: "grant", op.KindExtend: "extend", op.KindRevokeEra: "revoke-era",
	op.KindRevokeSubject: "revoke-subject", op.KindEnroll: "enroll",
	op.KindAssert: "assert", op.KindRetract: "retract", op.KindRetire: "retire", op.KindAdopt: "adopt",
	op.KindAnchorSet: "anchor-set", op.KindRootKeys: "root-keys", op.KindPool: "pool", op.KindUpgrade: "upgrade"}

func kind(k op.Kind) string {
	if int(k) < len(kindNames) && kindNames[k] != "" {
		return kindNames[k]
	}
	return fmt.Sprintf("kind %d", k)
}

var actionNames = [...]string{op.ActGrant: "grant", op.ActEnroll: "enroll", op.ActEnrollOwn: "enroll-own",
	op.ActRule: "rule", op.ActRoute: "route", op.ActRouteOwn: "route-own", op.ActPool: "pool"}

func Action(a op.Action) string {
	if int(a) < len(actionNames) {
		return actionNames[a]
	}
	return ""
}

func ParseAction(s string) (op.Action, bool) {
	if s == "" {
		return 0, false
	}
	for a, name := range actionNames {
		if name == s {
			return op.Action(a), true
		}
	}
	return 0, false
}

func Stamp(t uint64) string {
	return fmt.Sprintf("%s (@%d)", time.Unix(int64(t), 0).Format("2006-01-02 15:04:05 MST"), t)
}

func Path(p op.Path) string {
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

func Ref(author op.KeyID, counter uint64, name namer) string {
	return name(author) + ":" + strconv.FormatUint(counter, 10)
}

func FactRef(r op.FactRef, name namer) string {
	return fmt.Sprintf("%s.%d", Ref(r.Author, r.Counter, name), r.Index)
}

func list(n int, item func(c *op.Cursor) string, l op.List) string {
	return joined(n, item, l, ",")
}

func joined(n int, item func(c *op.Cursor) string, l op.List, sep string) string {
	if l.Len() == 0 {
		return "none"
	}
	parts := make([]string, 0, n)
	for c := l.Cursor(); c.Next(); {
		parts = append(parts, item(&c))
	}
	return strings.Join(parts, sep)
}

func Caps(cs op.Caps) string {
	return list(cs.Len(), func(c *op.Cursor) string {
		cp := c.Cap()
		name := Action(cp.Action)
		if cp.Area.Len() == 0 {
			return name
		}
		return name + ":" + joined(cp.Area.Len(), func(c *op.Cursor) string {
			a := c.AreaItem()
			if a.Subtree {
				return Path(a.Path) + "/*"
			}
			return Path(a.Path)
		}, cp.Area.List, "|")
	}, cs.List)
}

func paths(ps op.Paths) string {
	return list(ps.Len(), func(c *op.Cursor) string { return Path(c.Path()) }, ps.List)
}

func tag(t op.Tag, name namer) string {
	if t.Kind == op.UserTag {
		return "@" + name(t.Subject)
	}
	return Path(t.Path)
}

func prefix(p op.Prefix) string {
	var a netip.Addr
	if p.Size == 4 {
		a = netip.AddrFrom4([4]byte(p.Addr[:4]))
	} else {
		a = netip.AddrFrom16(p.Addr)
	}
	return netip.PrefixFrom(a, int(p.Bits)).String()
}

func Endpoint(a op.Anchor) string {
	if !a.HasEndpoint {
		return ""
	}
	e := &a.Endpoint
	return " at " + netip.AddrPortFrom(e.Addr.Netip(), e.Port).String() + " p2p " + strconv.Itoa(int(e.P2PPort)) + " node " + hex.EncodeToString(e.NodeID[:])
}

func prefixes(ps op.Prefixes) string {
	return list(ps.Len(), func(c *op.Cursor) string { return prefix(c.Prefix()) }, ps.List)
}

func ports(ps op.PortRanges) string {
	return list(ps.Len(), func(c *op.Cursor) string {
		r := c.PortRange()
		var proto string
		switch r.Proto {
		case op.ProtoTCP:
			proto = "tcp"
		case op.ProtoUDP:
			proto = "udp"
		default:
			return fmt.Sprint(r.Proto)
		}
		if r.Low == r.High {
			return fmt.Sprintf("%s:%d", proto, r.Low)
		}
		return fmt.Sprintf("%s:%d-%d", proto, r.Low, r.High)
	}, ps.List)
}

func Op(o *op.Op, name namer) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s by %s", kind(o.Kind), name(o.Author))
	if o.HasEra {
		fmt.Fprintf(&b, " in era %s", Ref(o.Era.Author, o.Era.Counter, name))
	}
	if !o.Kind.IsRevoke() {
		fmt.Fprintf(&b, ", counter %d", o.Counter)
	}
	fmt.Fprintf(&b, ", valid until %s, chain %s\n", Stamp(o.NotAfter), string(o.ChainID))
	body := &o.Body
	line := func(format string, args ...any) { fmt.Fprintf(&b, "  "+format+"\n", args...) }
	ref := func(r op.FactRef) string { return FactRef(r, name) }
	switch o.Kind {
	case op.KindGrant:
		g := &body.Grant
		subject := name(g.Subject.ID())
		if len(g.Label) > 0 {
			subject += " (new subject " + string(g.Label) + ")"
		}
		line("subject %s", subject)
		line("caps %s", Caps(g.Caps))
		line("limits nodes %d, devices %d, facts %d; term %s", g.NodeLimit, g.DeviceLimit, g.FactLimit, Stamp(g.Term))
	case op.KindExtend:
		line("era %s to term %s", Ref(body.Extend.Era.Author, body.Extend.Era.Counter, name), Stamp(body.Extend.Term))
	case op.KindRevokeEra:
		line("era %s", Ref(body.RevokeEra.Era.Author, body.RevokeEra.Era.Counter, name))
	case op.KindRevokeSubject:
		line("subject %s", name(body.RevokeSubject.Subject))
	case op.KindEnroll:
		en := &body.Enroll
		line("node %s named %s, WireGuard %x", name(en.Node.ID()), string(en.Name), en.WireGuard[:])
		if en.Owner.Personal {
			line("personal device of %s", name(en.Owner.Subject))
		} else {
			line("area %s", Path(en.Owner.Area))
		}
		if en.Tags.Len() > 0 {
			line("tags %s", paths(en.Tags))
		}
		if en.HasIPv4 {
			line("IPv4 %s", netip.AddrFrom4(en.IPv4))
		}
		if en.HasReplace {
			line("replaces %s, transfer of the name and address %v", ref(en.Replace.Node), en.Replace.Transfer)
		}
	case op.KindPool:
		v := &body.Pool
		line("pool key %s for area %s, tags %s", name(v.Key.ID()), Path(v.Owner), paths(v.Tags))
		line("%d members", v.MemberLimit)
	case op.KindAssert:
		f := &body.Assert.Fact
		switch f.Kind {
		case op.FactTag:
			line("tag %s on %s", Path(f.Tag), ref(f.Node))
		case op.FactAllow:
			line("allow %s -> %s ports %s prefixes %s", tag(f.Source, name), tag(f.Destination, name), ports(f.Ports), prefixes(f.Prefixes))
		case op.FactRoute:
			line("route %s via %s", prefixes(f.Prefixes), ref(f.Node))
			if f.DNS.Len() > 0 {
				line("dns %s", list(f.DNS.Len(), func(c *op.Cursor) string { return c.Address().Netip().String() }, f.DNS.List))
			}
		}
	case op.KindRetract:
		line("facts %s", list(body.Retract.Facts.Len(), func(c *op.Cursor) string { return ref(c.FactRef()) }, body.Retract.Facts.List))
	case op.KindRetire:
		line("node or pool %s", ref(body.Retire.Node))
	case op.KindAdopt:
		a := &body.Adopt
		line("eras %s", list(a.Eras.Len(), func(c *op.Cursor) string { r := c.EraRef(); return Ref(r.Author, r.Counter, name) }, a.Eras.List))
		line("facts %s", list(a.Facts.Len(), func(c *op.Cursor) string { return ref(c.FactRef()) }, a.Facts.List))
	case op.KindAnchorSet:
		s := &body.AnchorSet
		line("remove validators %s", list(s.Remove.Len(), func(c *op.Cursor) string { v := c.ValidatorKey(); return fmt.Sprintf("%x", v[:]) }, s.Remove.List))
		line("add %s", list(s.Add.Len(), func(c *op.Cursor) string {
			a := c.Anchor()
			return fmt.Sprintf("validator %x freshness %s%s", a.Validator[:], name(a.Freshness.ID()), Endpoint(a))
		}, s.Add.List))
	case op.KindRootKeys:
		r := &body.RootKeys
		line("root keys %s, threshold %d", list(r.Keys.Len(), func(c *op.Cursor) string { k := c.PubKey(); return name(k.ID()) }, r.Keys.List), r.Threshold)
	case op.KindUpgrade:
		line("rules version %d from %s", body.Upgrade.Version, Stamp(body.Upgrade.At))
	}
	return b.String()
}

func Shown(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || unicode.IsPrint(r) {
			return r
		}
		return '?'
	}, s)
}

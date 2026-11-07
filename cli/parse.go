package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"

	"github.com/crn4/writ/op"
)

var ErrValue = errors.New("invalid value")

func newFlags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

func parseFlags(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("%s: %w", fs.Name(), err)
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("%s: unexpected %q", fs.Name(), fs.Arg(0))
	}
	return nil
}

func parseNamed(fs *flag.FlagSet, args []string) (string, error) {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return "", fmt.Errorf("%s: %w", fs.Name(), ErrUsage)
	}
	return args[0], parseFlags(fs, args[1:])
}

func parseDuration(s string) (uint64, error) {
	if s == "" {
		return 0, ErrValue
	}
	unit := uint64(1)
	switch s[len(s)-1] {
	case 's':
		s = s[:len(s)-1]
	case 'm':
		unit, s = 60, s[:len(s)-1]
	case 'h':
		unit, s = 3600, s[:len(s)-1]
	case 'd':
		unit, s = 86400, s[:len(s)-1]
	}
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("duration %q: %w", s, ErrValue)
	}
	return n * unit, nil
}

func parseTime(s string, now uint64) (uint64, error) {
	if abs, ok := strings.CutPrefix(s, "@"); ok {
		t, err := strconv.ParseUint(abs, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("time %q: %w", s, ErrValue)
		}
		return t, nil
	}
	d, err := parseDuration(strings.TrimPrefix(s, "+"))
	if err != nil {
		return 0, err
	}
	return now + d, nil
}

func parsePath(s string) (op.Path, error) {
	if s == "" {
		return op.Path{}, fmt.Errorf("empty path: %w", ErrValue)
	}
	return op.NewPath(strings.Split(s, "/")...)
}

func parsePaths(s string) (op.Paths, error) {
	var ps []op.Path
	for _, item := range split(s) {
		p, err := parsePath(item)
		if err != nil {
			return op.Paths{}, err
		}
		ps = append(ps, p)
	}
	return op.NewPaths(ps...)
}

func split(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

var actions = map[string]op.Action{
	"grant": op.ActGrant, "enroll": op.ActEnroll, "enroll-own": op.ActEnrollOwn,
	"rule": op.ActRule, "route": op.ActRoute, "route-own": op.ActRouteOwn, "pool": op.ActPool,
}

func parseCaps(s string) (op.Caps, error) {
	areas := map[op.Action][]op.AreaItem{}
	var order []op.Action
	for _, item := range split(s) {
		name, area, ok := strings.Cut(item, ":")
		act, known := actions[name]
		if !known {
			return op.Caps{}, fmt.Errorf("capability %q: %w", item, ErrValue)
		}
		if _, seen := areas[act]; !seen {
			order = append(order, act)
			areas[act] = nil
		}
		if !ok {
			continue
		}
		for _, a := range strings.Split(area, "|") {
			path, subtree := strings.CutSuffix(a, "/*")
			p, err := parsePath(path)
			if err != nil {
				return op.Caps{}, err
			}
			areas[act] = append(areas[act], op.AreaItem{Path: p, Subtree: subtree})
		}
	}
	cs := make([]op.Cap, 0, len(order))
	for _, act := range order {
		var a op.Area
		if len(areas[act]) > 0 {
			var err error
			if a, err = op.NewArea(areas[act]...); err != nil {
				return op.Caps{}, err
			}
		}
		cs = append(cs, op.Cap{Action: act, Area: a})
	}
	return op.NewCaps(cs...)
}

func parsePorts(s string) (op.PortRanges, error) {
	var rs []op.PortRange
	for _, item := range split(s) {
		proto, ports, _ := strings.Cut(item, ":")
		var r op.PortRange
		switch proto {
		case "tcp":
			r.Proto = op.ProtoTCP
		case "udp":
			r.Proto = op.ProtoUDP
		default:
			n, err := strconv.ParseUint(proto, 10, 8)
			if err != nil || ports != "" {
				return op.PortRanges{}, fmt.Errorf("ports %q: %w", item, ErrValue)
			}
			rs = append(rs, op.PortRange{Proto: uint8(n)})
			continue
		}
		lo, hi, isRange := strings.Cut(ports, "-")
		low, err := strconv.ParseUint(lo, 10, 16)
		if err != nil {
			return op.PortRanges{}, fmt.Errorf("ports %q: %w", item, ErrValue)
		}
		high := low
		if isRange {
			if high, err = strconv.ParseUint(hi, 10, 16); err != nil {
				return op.PortRanges{}, fmt.Errorf("ports %q: %w", item, ErrValue)
			}
		}
		r.Low, r.High = uint16(low), uint16(high)
		rs = append(rs, r)
	}
	return op.NewPortRanges(rs...)
}

func parsePrefixes(s string) (op.Prefixes, error) {
	var ps []op.Prefix
	for _, item := range split(s) {
		np, err := netip.ParsePrefix(item)
		if err != nil || np.Masked() != np {
			return op.Prefixes{}, fmt.Errorf("prefix %q: %w", item, ErrValue)
		}
		var p op.Prefix
		addr := np.Addr()
		if addr.Is4() {
			a := addr.As4()
			p.Size = 4
			copy(p.Addr[:], a[:])
		} else {
			a := addr.As16()
			p.Size = 16
			copy(p.Addr[:], a[:])
		}
		p.Bits = uint8(np.Bits())
		ps = append(ps, p)
	}
	return op.NewPrefixes(ps...)
}

func parseAddresses(s string) (op.Addresses, error) {
	var as []op.Address
	for _, item := range split(s) {
		a, err := netip.ParseAddr(item)
		if err != nil || a.Zone() != "" || a.Is4In6() {
			return op.Addresses{}, fmt.Errorf("address %q: %w", item, ErrValue)
		}
		as = append(as, addressOf(a))
	}
	if len(as) > op.MaxDNS {
		return op.Addresses{}, fmt.Errorf("at most %d DNS servers: %w", op.MaxDNS, ErrValue)
	}
	a, err := op.NewAddresses(as...)
	if err != nil {
		return op.Addresses{}, fmt.Errorf("DNS servers %q: %w", s, ErrValue)
	}
	return a, nil
}

func addressOf(a netip.Addr) op.Address {
	if a.Is4() {
		b := a.As4()
		var out op.Address
		out.Size = 4
		copy(out.Addr[:], b[:])
		return out
	}
	return op.Address{Addr: a.As16(), Size: 16}
}

func parseIPv4(s string) ([4]byte, error) {
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Is4() {
		return [4]byte{}, fmt.Errorf("IPv4 %q: %w", s, ErrValue)
	}
	return a.As4(), nil
}

func (e *Env) parseRef(s string) (op.KeyID, uint64, uint32, bool, error) {
	author, rest, ok := strings.Cut(s, ":")
	if !ok {
		return op.KeyID{}, 0, 0, false, fmt.Errorf("reference %q: want NAME:COUNTER[.INDEX]: %w", s, ErrValue)
	}
	id, err := e.id(author)
	if err != nil {
		return op.KeyID{}, 0, 0, false, err
	}
	counter, index, hasIndex := strings.Cut(rest, ".")
	c, err := strconv.ParseUint(counter, 10, 32)
	if err != nil || c == 0 {
		return op.KeyID{}, 0, 0, false, fmt.Errorf("reference %q: %w", s, ErrValue)
	}
	var i uint64
	if hasIndex {
		if i, err = strconv.ParseUint(index, 10, 32); err != nil {
			return op.KeyID{}, 0, 0, false, fmt.Errorf("reference %q: %w", s, ErrValue)
		}
	}
	return id, c, uint32(i), hasIndex, nil
}

func (e *Env) eraRef(s string) (op.EraRef, error) {
	id, c, _, hasIndex, err := e.parseRef(s)
	if err == nil && hasIndex {
		err = fmt.Errorf("era reference %q has no index: %w", s, ErrValue)
	}
	return op.EraRef{Author: id, Counter: c}, err
}

func (e *Env) factRef(s string) (op.FactRef, error) {
	id, c, i, _, err := e.parseRef(s)
	return op.FactRef{Author: id, Counter: c, Index: i}, err
}

func (e *Env) eraRefs(s string) (op.EraRefs, error) {
	var rs []op.EraRef
	for _, item := range split(s) {
		r, err := e.eraRef(item)
		if err != nil {
			return op.EraRefs{}, err
		}
		rs = append(rs, r)
	}
	return op.NewEraRefs(rs...)
}

func (e *Env) factRefs(s string) (op.FactRefs, error) {
	var rs []op.FactRef
	for _, item := range split(s) {
		r, err := e.factRef(item)
		if err != nil {
			return op.FactRefs{}, err
		}
		rs = append(rs, r)
	}
	return op.NewFactRefs(rs...)
}

func (e *Env) refString(author op.KeyID, counter uint64) string {
	return e.nameOf(author) + ":" + strconv.FormatUint(counter, 10)
}

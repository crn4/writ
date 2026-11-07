package op

import (
	"bytes"

	"github.com/crn4/writ/codec"
)

func (p Path) HasPrefix(q Path) bool {
	pc, qc := p.Labels(), q.Labels()
	for {
		ql, ok := qc.Next()
		if !ok {
			return true
		}
		pl, ok := pc.Next()
		if !ok || !bytes.Equal(pl, ql) {
			return false
		}
	}
}

func (a AreaItem) Covers(q Path) bool {
	if a.Subtree {
		return q.HasPrefix(a.Path)
	}
	return a.Path.Equal(q)
}

func (a AreaItem) Contains(b AreaItem) bool {
	if b.Subtree && !a.Subtree {
		return false
	}
	return a.Covers(b.Path)
}

func (a Area) Covers(q Path) bool {
	for c := a.Cursor(); c.Next(); {
		if c.AreaItem().Covers(q) {
			return true
		}
	}
	return false
}

func (a Area) Contains(sub Area) bool {
	for c := sub.Cursor(); c.Next(); {
		item := c.AreaItem()
		covered := false
		for d := a.Cursor(); d.Next() && !covered; {
			covered = d.AreaItem().Contains(item)
		}
		if !covered {
			return false
		}
	}
	return true
}

func (c Caps) Find(act Action) (Cap, bool) {
	for cur := c.Cursor(); cur.Next(); {
		if cp := cur.Cap(); cp.Action == act {
			return cp, true
		}
	}
	return Cap{}, false
}

func (c Caps) Contains(sub Caps) bool {
	for cur := sub.Cursor(); cur.Next(); {
		want := cur.Cap()
		have, ok := c.Find(want.Action)
		if !ok || !have.Area.Contains(want.Area) {
			return false
		}
	}
	return true
}

func ParseCaps(raw []byte) (Caps, error) {
	l, err := parse(raw, elemCap, set)
	return Caps{l}, err
}

func ParsePaths(raw []byte) (Paths, error) {
	l, err := parse(raw, elemPath, set)
	return Paths{l}, err
}

func ParsePrefixes(raw []byte) (Prefixes, error) {
	l, err := parse(raw, elemPrefix, set)
	return Prefixes{l}, err
}

func ParseAddresses(raw []byte) (Addresses, error) {
	l, err := parse(raw, elemAddress, set)
	return Addresses{l}, err
}

func DecodeAddresses(d *codec.Decoder, lim *Limits) (Addresses, error) {
	var a Addresses
	bound := Limits{MaxList: min(lim.MaxList, MaxDNS), MaxPathDepth: lim.MaxPathDepth}
	err := a.decode(d, &bound, elemAddress, setNonEmpty)
	return a, err
}

func ParsePortRanges(raw []byte) (PortRanges, error) {
	l, err := parse(raw, elemPortRange, set)
	return PortRanges{l}, err
}

func DecodePath(d *codec.Decoder, lim *Limits) (Path, error) {
	var p Path
	err := p.decode(d, lim)
	return p, err
}

func DecodeCaps(d *codec.Decoder, lim *Limits) (Caps, error) {
	var c Caps
	err := c.decode(d, lim, elemCap, set)
	return c, err
}

func DecodePaths(d *codec.Decoder, lim *Limits) (Paths, error) {
	var p Paths
	err := p.decode(d, lim, elemPath, set)
	return p, err
}

func DecodePrefixes(d *codec.Decoder, lim *Limits) (Prefixes, error) {
	var p Prefixes
	err := p.decode(d, lim, elemPrefix, set)
	return p, err
}

func DecodePortRanges(d *codec.Decoder, lim *Limits) (PortRanges, error) {
	var p PortRanges
	err := p.decode(d, lim, elemPortRange, set)
	return p, err
}

func DecodeAnchors(d *codec.Decoder, lim *Limits) (Anchors, error) {
	var a Anchors
	err := a.decode(d, lim, elemAnchor, set)
	return a, err
}

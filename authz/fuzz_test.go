package authz

import (
	"net/netip"
	"testing"

	"github.com/crn4/writ/op"
)

func referenceCaps(raw []byte, act op.Action, p op.Path) (has, covers bool) {
	caps, err := op.ParseCaps(raw)
	if err != nil {
		return false, false
	}
	for cur := caps.Cursor(); cur.Next(); {
		if cp := cur.Cap(); cp.Action == act {
			has = true
			covers = covers || cp.Area.Covers(p)
		}
	}
	return has, covers
}

func FuzzCaps(f *testing.F) {
	corp, _ := op.NewPath("corp")
	dev, _ := op.NewPath("corp", "dev")
	web, _ := op.NewPath("corp", "web")
	lab, _ := op.NewPath("lab")
	area, _ := op.NewArea(op.AreaItem{Path: corp, Subtree: true})
	exact, _ := op.NewArea(op.AreaItem{Path: web})
	both, _ := op.NewArea(op.AreaItem{Path: lab, Subtree: true}, op.AreaItem{Path: web})
	seeds := [][]op.Cap{
		{{Action: op.ActEnroll, Area: area}},
		{{Action: op.ActGrant, Area: area}, {Action: op.ActRule, Area: exact}, {Action: op.ActRouteOwn}},
		{{Action: op.ActPool, Area: both}},
	}
	for i, s := range seeds {
		c, err := op.NewCaps(s...)
		if err != nil {
			f.Fatal(err)
		}
		prev, _ := op.NewCaps(seeds[(i+1)%len(seeds)]...)
		for _, p := range []op.Path{corp, dev, web, lab} {
			f.Add(c.Bytes(), prev.Bytes(), p.Bytes())
		}
	}
	f.Add([]byte{}, []byte{0x80}, corp.Bytes())
	f.Fuzz(func(t *testing.T, raw, prev, rawPath []byte) {
		p, err := op.ParsePath(rawPath)
		if err != nil {
			p = dev
		}
		var fresh, reused Caps
		fresh.Load(raw)
		reused.Load(prev)
		reused.Load(raw)
		for act := op.ActGrant; act <= op.ActLast; act++ {
			has, covers := referenceCaps(raw, act, p)
			for _, c := range []*Caps{&fresh, &reused} {
				if c.Has(act) != has || c.Covers(act, p) != (has && covers) || c.Covers(act) != has {
					t.Fatalf("action %d: has %v covers %v, reference %v %v", act, c.Has(act), c.Covers(act, p), has, covers)
				}
				if c.CoversAll(act, p, op.Paths{}) != (has && covers) {
					t.Fatalf("action %d: covers all disagrees", act)
				}
			}
		}
	})
}

func addr(p *op.Prefix) netip.Addr {
	if p.Size == 4 {
		return netip.AddrFrom4([4]byte(p.Addr[:4]))
	}
	return netip.AddrFrom16(p.Addr)
}

func referenceWithin(p, r *op.Prefix) bool {
	return p.Size == r.Size && p.Bits >= r.Bits && netip.PrefixFrom(addr(r), int(r.Bits)).Contains(addr(p))
}

func FuzzReservedRoute(f *testing.F) {
	f.Add([]byte{127, 0, 0, 1}, uint8(32), []byte{0xfd, 1, 2, 3, 4, 5})
	f.Add([]byte{0xfd, 1, 2, 3, 4, 5, 6, 7, 0, 0, 0, 0, 0, 0, 0, 0}, uint8(64), []byte{0xfd, 1, 2, 3, 4, 5})
	f.Add([]byte{100, 64}, uint8(12), []byte{0xfd})
	f.Add([]byte{0xfe, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, uint8(16), []byte{0xfd})
	f.Fuzz(func(t *testing.T, raw []byte, bits uint8, rawNetwork []byte) {
		p := op.Prefix{Size: 4}
		if len(raw) > 4 {
			p.Size = 16
		}
		copy(p.Addr[:p.Size], raw)
		if p.Size == 16 && [12]byte(p.Addr[:12]) == [12]byte{10: 0xff, 11: 0xff} {
			return
		}
		p.Bits = bits % (8*p.Size + 1)
		masked := netip.PrefixFrom(addr(&p), int(p.Bits)).Masked().Addr().AsSlice()
		p.Addr = [16]byte{}
		copy(p.Addr[:], masked)
		var network [6]byte
		copy(network[:], rawNetwork)
		own := op.Prefix{Size: 16, Bits: 48}
		copy(own.Addr[:], network[:])
		want := referenceWithin(&p, &own)
		reserved := op.Reserved()
		for i := range reserved {
			if within(&p, &reserved[i]) != referenceWithin(&p, &reserved[i]) {
				t.Fatalf("%v in %v", p, reserved[i])
			}
			want = want || referenceWithin(&p, &reserved[i])
		}
		ps, err := op.NewPrefixes(p)
		if err != nil {
			t.Fatal(err)
		}
		if got := ReservedRoute(ps, network); got != want {
			t.Fatalf("%v with network %x: got %v, want %v", p, network, got, want)
		}
	})
}

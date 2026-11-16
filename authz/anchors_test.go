package authz

import (
	"testing"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/state"
)

func TestAnchorChange1(t *testing.T) {
	const now = 1_800_000_000
	set := func(since ...uint64) []state.Anchor {
		out := make([]state.Anchor, len(since))
		for i, s := range since {
			out[i] = state.Anchor{Validator: op.ValidatorKey{byte(i + 1)}, Since: s}
		}
		return out
	}
	rm := func(vs ...byte) *op.Validators {
		keys := make([]op.ValidatorKey, len(vs))
		for i, v := range vs {
			keys[i] = op.ValidatorKey{v}
		}
		l, err := op.NewValidators(keys...)
		if err != nil {
			t.Fatal(err)
		}
		return &l
	}
	young, mature := uint64(now-AnchorTenure+1), uint64(now-AnchorTenure)
	for _, c := range []struct {
		name  string
		cur   []state.Anchor
		rm    *op.Validators
		added int
		ok    bool
	}{
		{"1 → 2", set(0), rm(), 1, true},
		{"replace the only anchor", set(0), rm(1), 1, false},
		{"remove the only anchor", set(0), rm(1), 0, false},
		{"2 → 1 keeping a genesis anchor", set(0, now-10), rm(2), 0, true},
		{"2 → 1 keeping a young anchor", set(0, young), rm(1), 0, false},
		{"2 → 1 keeping an anchor exactly 30 days in", set(0, mature), rm(1), 0, true},
		{"replace one of 3", set(0, 0, 0), rm(1), 1, true},
		{"replace two of 3", set(0, 0, 0), rm(1, 2), 2, true},
		{"4 → 5", set(0, 0, 0, 0), rm(), 1, true},
		{"4: two changes at once", set(0, 0, 0, 0), rm(1), 1, false},
		{"5 → 4", set(0, 0, 0, 0, now-1), rm(5), 0, true},
		{"6: one change", set(0, 0, 0, 0, 0, 0), rm(1), 0, true},
		{"6: two changes, a third", set(0, 0, 0, 0, 0, 0), rm(1), 1, false},
		{"7: two changes", set(0, 0, 0, 0, 0, 0, 0), rm(1), 1, true},
		{"7: three changes", set(0, 0, 0, 0, 0, 0, 0), rm(1, 2), 1, false},
		{"only young survivors", set(0, young, young), rm(1), 0, false},
		{"a survivor from the future", set(0, now+1), rm(1), 0, false},
	} {
		if got := AnchorChange1(c.cur, c.rm, c.added, now); got != c.ok {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

func TestPublicAddress(t *testing.T) {
	network := params.ULA{0xfd, 0x10, 0x20, 0x30, 0x40, 0x50}
	v4 := func(a, b, c, d byte) op.Address { return op.Address{Addr: [16]byte{a, b, c, d}, Size: 4} }
	v6 := func(prefix ...byte) op.Address {
		var a op.Address
		copy(a.Addr[:], prefix)
		a.Size = 16
		a.Addr[15] |= 1
		return a
	}
	for _, c := range []struct {
		name string
		a    op.Address
		ok   bool
	}{
		{"a public IPv4", v4(203, 0, 113, 7), true},
		{"a private IPv4", v4(10, 1, 2, 3), true},
		{"loopback", v4(127, 0, 0, 1), false},
		{"the network's IPv4", v4(100, 64, 0, 1), false},
		{"link-local", v4(169, 254, 1, 1), false},
		{"0/8", v4(0, 1, 2, 3), false},
		{"a public IPv6", v6(0x20, 0x01, 0x0d, 0xb8), true},
		{"the network's /48", v6(0xfd, 0x10, 0x20, 0x30, 0x40, 0x50), false},
		{"IPv6 link-local", v6(0xfe, 0x80), false},
	} {
		if got := PublicAddress(&c.a, network); got != c.ok {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

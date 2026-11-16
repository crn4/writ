package authz

import (
	"testing"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

func TestAnchorSet1AnchorTenureIs30Days(t *testing.T) {
	if AnchorTenure != 30*86400 {
		t.Fatalf("AnchorTenure %d", AnchorTenure)
	}
}

func TestAnchorSet1AnchorChange1More(t *testing.T) {
	const now = 1_800_000_000
	set := func(n int) []state.Anchor {
		out := make([]state.Anchor, n)
		for i := range out {
			out[i] = state.Anchor{Validator: op.ValidatorKey{byte(i + 1)}}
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
	for _, c := range []struct {
		name  string
		cur   []state.Anchor
		rm    *op.Validators
		added int
		ok    bool
	}{
		{"5 → 3", set(5), rm(4, 5), 0, false},
		{"4 → 6", set(4), rm(), 2, false},
		{"3 → 5", set(3), rm(), 2, true},
		{"7 → 5", set(7), rm(6, 7), 0, true},
	} {
		if got := AnchorChange1(c.cur, c.rm, c.added, now); got != c.ok {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

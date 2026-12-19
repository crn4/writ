package fold

import (
	"fmt"
	"testing"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

func sound(s *state.State) bool {
	c := s.Control()
	return state.AnchorsSound(c.Anchors, func(k state.KID) bool { return s.Key(k).Role == state.RoleFreshness }, max(c.AppVersion, c.Next))
}

func TestEveryStateHasSoundAnchors(t *testing.T) {
	seen := map[string]int{}
	for rules := range Rules + 1 {
		for seed := range uint64(24) {
			t.Run(fmt.Sprint(rules, "/", seed), func(t *testing.T) {
				d := newDiff(t, seed)
				d.n = newNetOn(t, rules, 1+int(seed%3), nil)
				d.fuzz, d.upgrades = true, true
				for i := range 60 {
					d.step()
					c := d.n.s.Control()
					if !sound(d.n.s) {
						t.Fatalf("step %d: anchors %+v under rules %d, next %d", i, c.Anchors, c.AppVersion, c.Next)
					}
					addressed, bare := 0, 0
					for _, a := range c.Anchors {
						if a.Endpoint.Port != 0 {
							addressed++
						} else {
							bare++
						}
					}
					switch {
					case c.Pending(d.n.now):
						seen["pending"]++
					case addressed > 0 && bare > 0:
						seen["mixed"]++
					}
					seen[fmt.Sprint("rules ", d.n.s.Version(d.n.now))]++
				}
				restore(t, d.n.s, uint8(seed%4))
				var anchors []op.Anchor
				for _, a := range d.n.s.Control().Anchors {
					k := d.n.s.Key(a.Freshness)
					anchors = append(anchors, op.Anchor{Validator: a.Validator, Freshness: op.PubKey{Alg: k.Alg, Bytes: k.Raw()}, HasEndpoint: a.Endpoint.Port != 0, Endpoint: a.Endpoint})
				}
				v := d.n.s.Version(d.n.now)
				d.n.s.Regenesis([]byte("writ-regen"), v, anchors)
				if !sound(d.n.s) {
					t.Fatal("after a Regenesis")
				}
				seen["regenesis"]++
				restore(t, d.n.s, 0)
			})
		}
	}
	for _, k := range []string{"rules 0", "rules 1", "rules 2", "pending", "mixed", "regenesis"} {
		if seen[k] == 0 {
			t.Errorf("no state %s: %v", k, seen)
		}
	}
	t.Logf("%v", seen)
}

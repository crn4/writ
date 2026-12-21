package opgen

import (
	"testing"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
)

func TestLargestOperations(t *testing.T) {
	lim := params.Default().Limits
	least := map[string]int{"grant": 805813, "extend": 2308, "revoke era": 2295, "revoke subject": 2289, "enroll": 136481, "pool": 136267,
		"allow": 10201, "tag": 2827, "route": 7498, "retract": 13782, "retire": 2304, "adopt": 24025, "anchor set": 16825, "root keys": 5560, "upgrade": 2277}
	seen := map[op.Kind]bool{}
	facts := map[op.FactKind]bool{}
	for _, c := range Largest(lim) {
		floor, ok := least[c.Name]
		if !ok {
			t.Fatalf("%s: no least size", c.Name)
		}
		delete(least, c.Name)
		if len(c.Envelope) < floor {
			t.Errorf("%s: %d bytes, below %d", c.Name, len(c.Envelope), floor)
		}
		if len(c.Envelope) != max(len(c.Root), len(c.Authored)) {
			t.Fatalf("%s: %d bytes, not the larger of %d and %d", c.Name, len(c.Envelope), len(c.Root), len(c.Authored))
		}
		for form, b := range map[string][]byte{"root": c.Root, "authored": c.Authored} {
			var e op.Envelope
			if err := e.Decode(b, &lim); err != nil {
				t.Fatalf("%s, %s: decode %d bytes: %v", c.Name, form, len(b), err)
			}
			if e.Op.Kind != c.Kind || e.Op.Author.IsRoot() != (form == "root") {
				t.Fatalf("%s, %s: kind %d, root author %v", c.Name, form, e.Op.Kind, e.Op.Author.IsRoot())
			}
			if e.Op.Kind == op.KindAssert {
				facts[e.Op.Body.Assert.Fact.Kind] = true
			}
		}
		seen[c.Kind] = true
		t.Logf("%s: %d bytes (%.1f KiB), hex %d bytes", c.Name, len(c.Envelope), float64(len(c.Envelope))/1024, 2*len(c.Envelope))
	}
	for name := range least {
		t.Errorf("no largest %s", name)
	}
	for _, k := range []op.FactKind{op.FactTag, op.FactAllow, op.FactRoute} {
		if !facts[k] {
			t.Errorf("no largest fact of kind %d", k)
		}
	}
	for k := range op.Kind(255) {
		if k.Valid() && !seen[k] {
			t.Errorf("no largest operation of kind %d", k)
		}
	}
}

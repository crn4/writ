package opgen

import (
	"testing"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
)

func TestLargestOperations(t *testing.T) {
	lim := params.Default().Limits
	seen := map[op.Kind]bool{}
	for _, c := range Largest(lim) {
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
		}
		seen[c.Kind] = true
		t.Logf("%s: %d bytes (%.1f KiB), hex %d bytes", c.Name, len(c.Envelope), float64(len(c.Envelope))/1024, 2*len(c.Envelope))
	}
	for k := range op.Kind(255) {
		if k.Valid() && !seen[k] {
			t.Errorf("no largest operation of kind %d", k)
		}
	}
}

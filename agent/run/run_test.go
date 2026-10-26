package run

import (
	"os"
	"testing"

	"github.com/crn4/writ/agent/config"
)

func TestAllowed(t *testing.T) {
	a := &Agent{cfg: config.Config{Control: config.Control{Allow: []uint32{1234}}}}
	own := uint32(os.Getuid())
	other := own + 4321
	for _, c := range []struct {
		uid  uint32
		want bool
	}{{0, true}, {own, true}, {1234, true}, {other, other == 1234}} {
		if got := a.allowed(c.uid); got != c.want {
			t.Fatalf("uid %d: got %v", c.uid, got)
		}
	}
}

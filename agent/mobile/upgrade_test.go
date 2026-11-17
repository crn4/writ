package mobile

import (
	"fmt"
	"testing"
	"time"

	"github.com/crn4/writ/fold"
)

func TestPhoneStatusShowsTheRulesInForce(t *testing.T) {
	if testing.Short() {
		t.Skip("runs a CometBFT anchor")
	}
	n := newNetwork(t)
	p := n.startPhone(t.TempDir(), n.bundle(n.c.URL(0)), &sleepClock{})
	within(t, 30*time.Second, "the server", func() bool { return p.get(n.srvAddr, 300*time.Millisecond) })
	if st := p.core.Status(); st.Protocol != 0 {
		t.Fatalf("rules %d in the status before any switch", st.Protocol)
	}
	for v := uint64(1); v <= fold.Rules; v++ {
		n.c.WaitTime(0, n.c.Upgrade(0, v, v+1))
		within(t, 60*time.Second, fmt.Sprintf("rules %d in the status past its switch", v), func() bool { return p.core.Status().Protocol == v })
	}
	within(t, 30*time.Second, "the server after the switch", func() bool { return p.get(n.srvAddr, 300*time.Millisecond) })
}

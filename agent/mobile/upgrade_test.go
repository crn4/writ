package mobile

import (
	"fmt"
	"testing"
	"time"

	"github.com/crn4/writ/anchor"
	"github.com/crn4/writ/anchor/anchortest"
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

func TestAPhoneBelowUnknownRulesShowsUpdate(t *testing.T) {
	if testing.Short() {
		t.Skip("runs a CometBFT anchor")
	}
	n := newNetworkOn(t, anchortest.NewTuned(t, anchortest.BuildTemp(t, "testrulesnext"), 1, func(tn *anchor.Testnet) { tn.Snapshots, tn.Keep = 1, 64 }))
	for v := uint64(1); v <= fold.Rules+1; v++ {
		n.c.WaitTime(0, n.c.Upgrade(0, v, v+1))
	}
	n.c.WaitHeight(0, n.c.Height(0)+3)
	top := n.c.Height(0) - 1
	p := n.startPhone(t.TempDir(), n.bundleAt(n.c.URL(0), top), &sleepClock{})
	within(t, 90*time.Second, "update in the status", func() bool { return p.core.Status().Code == "update" })
	if st := p.core.Status(); st.Error == "" || st.Up || st.Standing != "pending" || st.Refusal != "" || !st.Running || st.Height >= uint64(top) {
		t.Fatalf("the status below unknown rules: %+v", st)
	}
}

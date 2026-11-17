package run

import (
	"fmt"
	"testing"
	"time"

	"github.com/crn4/writ/anchor/anchortest"
	"github.com/crn4/writ/fold"
)

func TestUpgradeHoldsTheAgentOnUnknownRules(t *testing.T) {
	if testing.Short() {
		t.Skip("runs CometBFT nodes")
	}
	bin, err := anchortest.BuildTags(t.TempDir(), "../../anchor", "testrules2")
	if err != nil {
		t.Fatal(err)
	}
	c := anchortest.New(t, bin, 1)
	c.WaitHeight(0, 2)
	n := newNode(t, c, writeGenesis(t, &c.G))
	n.start()
	deadline := time.Now().Add(60 * time.Second)
	for n.agent.d.Status().Height < 2 && time.Now().Before(deadline) {
		time.Sleep(200 * time.Millisecond)
	}
	for v := uint64(1); v <= fold.Rules; v++ {
		h := uint64(c.WaitTime(0, c.Upgrade(0, v, v)))
		within(t, 60*time.Second, fmt.Sprintf("fresh past the switch to rules %d", v), func() bool {
			st := n.agent.d.Status()
			if st.Code == "update" {
				t.Fatalf("the agent stopped at rules %d it implements: %s", v, st.Err)
			}
			return st.Height >= h && st.Fresh
		})
	}
	c.Upgrade(0, fold.Rules+1, fold.Rules+1)
	deadline = time.Now().Add(90 * time.Second)
	for n.agent.d.Status().Code != "update" && time.Now().Before(deadline) {
		select {
		case err := <-n.done:
			t.Fatalf("the agent stopped: %v", err)
		case <-time.After(200 * time.Millisecond):
		}
	}
	st := n.agent.d.Status()
	if st.Code != "update" {
		t.Fatal("no update code")
	}
	select {
	case err := <-n.done:
		t.Fatalf("the agent stopped on unknown rules: %v", err)
	case <-time.After(5 * time.Second):
	}
	if cs := n.status(); cs.Up {
		t.Fatal("the tunnel is up on unknown rules")
	}
	n.stop()
}

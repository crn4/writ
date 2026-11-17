package run

import (
	"testing"
	"time"

	"github.com/crn4/writ/anchor/anchortest"
	"github.com/crn4/writ/op"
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
	T := uint64(time.Now().Unix()) + 12
	o := op.Op{Counter: 1, Kind: op.KindUpgrade}
	o.Body.Upgrade = op.Upgrade{Version: 1, At: T}
	c.Submit(0, c.Sign(&o, true))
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

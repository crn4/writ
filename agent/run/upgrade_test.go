package run

import (
	"fmt"
	"testing"
	"time"

	"github.com/crn4/writ/agent/control"
	"github.com/crn4/writ/anchor/anchortest"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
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
	ad := &admin{c: c, key: anchortest.Key(t, "admin")}
	area := must(op.NewArea(op.AreaItem{Path: path("t1"), Subtree: true}))
	grant := op.Op{Counter: 1, Kind: op.KindGrant}
	grant.Body.Grant = op.Grant{Subject: anchortest.Pub(&ad.key), Label: []byte("admin"), Caps: must(op.NewCaps(op.Cap{Action: op.ActEnroll, Area: area})),
		NodeLimit: 1, DeviceLimit: 1, FactLimit: 2, Term: c.Time + 30*params.Day}
	c.Submit(0, c.Sign(&grant, true, &ad.key))
	n := newNode(t, c, writeGenesis(t, &c.G))
	n.start()
	within(t, 60*time.Second, "fresh", func() bool { return n.agent.d.Status().Fresh })
	d, _ := enrollDraft(ad, n, "n")
	signed, err := control.Sign(n.cfg.Control.Socket, d.Append(nil), signWait)
	if err != nil {
		t.Fatal(err)
	}
	submit(c, signed)
	within(t, 60*time.Second, "the plan of the enrolled node", func() bool { return n.agent.view.Load() != nil })
	if p := n.agent.Public().Protocol; p != 0 {
		t.Fatalf("rules %d in the status before any switch", p)
	}
	for v := uint64(1); v <= fold.Rules; v++ {
		h := uint64(c.WaitTime(0, c.Upgrade(0, v, v+1)))
		within(t, 60*time.Second, fmt.Sprintf("fresh with rules %d in the status past its switch", v), func() bool {
			st := n.agent.d.Status()
			if st.Code == "update" {
				t.Fatalf("the agent stopped at rules %d it implements: %s", v, st.Err)
			}
			return st.Height >= h && st.Fresh && n.agent.Public().Protocol == v
		})
	}
	c.Upgrade(0, fold.Rules+1, fold.Rules+2)
	deadline := time.Now().Add(90 * time.Second)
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

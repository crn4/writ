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
	bin := anchortest.BuildTemp(t, "testrules2")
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

func TestUpgradeHoldsAPoolMemberOnUnknownRules(t *testing.T) {
	if testing.Short() {
		t.Skip("runs CometBFT nodes")
	}
	c := anchortest.New(t, anchortest.BuildTemp(t, "testrules2"), 1)
	c.WaitHeight(0, 3)
	pool := anchortest.Key(t, "ci")
	m := newPoolMember(t, c, writeGenesis(t, &c.G), &pool, 100*time.Second)
	m.cfg.Anchors = m.cfg.Anchors[:1]
	m.start()
	defer m.cancel()
	within(t, 60*time.Second, "the member fresh", func() bool { return m.member.d.Status().Fresh })
	for v := uint64(1); v <= fold.Rules; v++ {
		h := uint64(c.WaitTime(0, c.Upgrade(0, v, v)))
		within(t, 60*time.Second, fmt.Sprintf("the member past its switch to rules %d", v), func() bool {
			st := m.member.d.Status()
			if st.Code == "update" {
				t.Fatalf("the member stopped at rules %d it implements: %s", v, st.Err)
			}
			return st.Height >= h && st.Fresh
		})
	}
	c.Upgrade(0, fold.Rules+1, fold.Rules+1)
	deadline := time.Now().Add(90 * time.Second)
	for m.member.d.Status().Code != "update" && time.Now().Before(deadline) {
		select {
		case err := <-m.done:
			t.Fatalf("the member stopped: %v", err)
		case <-time.After(200 * time.Millisecond):
		}
	}
	if m.member.d.Status().Code != "update" {
		t.Fatal("no update code")
	}
	notAfter := time.Unix(int64(m.d.NotAfter), 0)
	if time.Until(notAfter) < 5*time.Second {
		t.Fatalf("the delegation ends %v after the update code; too close to tell a hold from an exit", time.Until(notAfter))
	}
	select {
	case err := <-m.done:
		t.Fatalf("the member stopped on unknown rules before its NotAfter: %v", err)
	case <-time.After(time.Until(notAfter) - 2*time.Second):
	}
	select {
	case err := <-m.done:
		if err != nil || time.Now().Before(notAfter) {
			t.Fatalf("the member stopped at %v with %v, NotAfter %v", time.Now(), err, notAfter)
		}
	case <-time.After(time.Until(notAfter) + 10*time.Second):
		t.Fatal("the member holds on unknown rules past its NotAfter")
	}
}

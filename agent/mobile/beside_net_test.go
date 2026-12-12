package mobile

import (
	"encoding/hex"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/crn4/writ/anchor"
	"github.com/crn4/writ/anchor/anchortest"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/op"
)

func TestPhoneBelowAnIncompatibleChangeOfTheAnchors(t *testing.T) {
	if testing.Short() {
		t.Skip("runs CometBFT anchors")
	}
	n := newNetworkOn(t, anchortest.NewTuned(t, anchorBin, 3, func(tn *anchor.Testnet) { tn.Snapshots, tn.Keep = 1, 64 }))
	n.c.WaitTime(0, n.c.Upgrade(0, 1, 2))
	var urls []string
	var keys []genesis.Key
	for i := range 3 {
		urls = append(urls, n.c.URL(i))
		keys = append(keys, n.c.G.Anchors[i].Freshness)
	}
	at := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), n.srvPort)
	pkg := func(h int64) []byte {
		return makeBundle(t, &n.c.G, strings.Join(urls, ","), keys, uint64(h), [32]byte(n.c.BlockHash(0, h)), n.srvKeys.NodePublic(), at, "server.t1.writ.internal")
	}
	dir := t.TempDir()
	p := n.startPhone(dir, pkg(n.c.Height(0)-1), &sleepClock{})
	within(t, 60*time.Second, "fresh with three anchors", func() bool { return p.core.Status().Fresh })
	p.core.Stop()
	n.c.WaitHeight(0, n.c.Height(0)+2)
	var vals []op.ValidatorKey
	for _, i := range []int{1, 2} {
		raw, err := hex.DecodeString(n.c.G.Anchors[i].Validator)
		if err != nil {
			t.Fatal(err)
		}
		vals = append(vals, op.ValidatorKey(raw))
	}
	rv, err := op.NewValidators(vals...)
	if err != nil {
		t.Fatal(err)
	}
	o := op.Op{Counter: 3, Kind: op.KindAnchorSet}
	o.Body.AnchorSet = op.AnchorSet{Remove: rv}
	h := n.c.Submit(0, n.c.Sign(&o, true))
	n.c.WaitHeight(0, h+2)
	n.c.Kill(1)
	n.c.Kill(2)
	n.c.WaitHeight(0, h+4)
	p = n.startPhone(dir, pkg(n.c.Height(0)-1), &sleepClock{})
	within(t, 60*time.Second, "fresh after a new package above the change", func() bool { return p.core.Status().Fresh })
	within(t, 30*time.Second, "the server after the change", func() bool { return p.get(n.srvAddr, 300*time.Millisecond) })
	if !slices.ContainsFunc(thisRun(p.core.logs.snapshot()), func(l string) bool {
		return strings.Contains(l, "started from a snapshot beside the ledger below the trusted block")
	}) {
		t.Fatalf("the phone did not start from a snapshot beside its ledger:\n%s", strings.Join(thisRun(p.core.logs.snapshot()), "\n"))
	}
}

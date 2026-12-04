//go:build snapstand

package relayd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/anchor"
	"github.com/crn4/writ/anchor/anchortest"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
)

func standInt(name string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(name)); err == nil {
		return v
	}
	return def
}

func TestSnapshotStartStand(t *testing.T) {
	admins, nodes, rate := standInt("WRIT_STAND_ADMINS", 500), standInt("WRIT_STAND_NODES", 10), max(1, standInt("WRIT_STAND_RATE", 40))
	root := anchortest.Key(t, "root")
	now := uint64(time.Now().Unix())
	g := genesis.Genesis{ChainID: anchortest.ChainID, Time: now, Params: params.Default(), Threshold: 1, RootKeys: []genesis.Key{genesis.KeyOf(anchortest.Pub(&root))}}
	tn := anchor.Testnet{Dir: t.TempDir(), Anchors: 1, Host: "127.0.0.1", BasePort: anchortest.FreeBase(t, 1), CommitMS: 1000, Renewal: 10, SourceConns: 64}
	if err := tn.Generate(&g); err != nil {
		t.Fatal(err)
	}
	nc, err := anchor.LoadNodeConfig(tn.Home(0))
	if err != nil {
		t.Fatal(err)
	}
	nc.App.SnapshotOps, nc.App.SnapshotSeconds, nc.App.SnapshotMinSeconds, nc.App.SnapshotKeep = admins*(nodes+1)-50, 86400, 0, 4
	if err := anchor.SaveNodeConfig(tn.Home(0), &nc); err != nil {
		t.Fatal(err)
	}
	c := anchortest.Attach(t, anchorBin, tn, g)
	c.Root, c.Time = root, now
	c.Start(0)
	c.WaitHeight(0, 2)
	cl := c.Client(0)
	tick := time.NewTicker(time.Second / time.Duration(rate))
	defer tick.Stop()
	send := func(tx []byte) {
		<-tick.C
		res, err := cl.BroadcastTxSync(context.Background(), tx)
		if err != nil || res.Code != 0 {
			t.Fatalf("broadcast: %v %+v", err, res)
		}
	}
	a, _ := op.NewArea(op.AreaItem{Path: must(op.NewPath("t1")), Subtree: true})
	caps, _ := op.NewCaps(op.Cap{Action: op.ActEnroll, Area: a})
	keys := make([]sig.PrivateKey, admins)
	begin := time.Now()
	for i := range admins {
		keys[i] = anchortest.Key(t, fmt.Sprintf("stand admin %d", i))
		o := op.Op{Counter: uint64(i + 1), Kind: op.KindGrant}
		o.Body.Grant = op.Grant{Subject: anchortest.Pub(&keys[i]), Label: []byte(fmt.Sprintf("admin%d", i)), Caps: caps, NodeLimit: uint32(nodes),
			DeviceLimit: 1, FactLimit: uint32(2*nodes + 4), Term: now + 30*params.Day}
		send(c.Sign(&o, true, &keys[i]))
	}
	for j := range nodes {
		for i := range admins {
			n := anchortest.Key(t, fmt.Sprintf("stand node %d %d", i, j))
			name := fmt.Sprintf("n%d-%d", i, j)
			o := op.Op{Author: anchortest.Pub(&keys[i]).ID(), HasEra: true, Era: op.EraRef{Counter: uint64(i + 1)}, Counter: uint64(j + 1), Kind: op.KindEnroll}
			o.Body.Enroll = op.Enroll{Node: anchortest.Pub(&n), WireGuard: sha256.Sum256([]byte(name)), Owner: op.Owner{Area: must(op.NewPath("t1"))}, Name: []byte(name),
				Tags: must(op.NewPaths(must(op.NewPath("t1", name))))}
			send(c.Sign(&o, false, &keys[i], &n))
		}
	}
	t.Logf("%d operations sent in %v", admins*(nodes+1), time.Since(begin).Round(time.Second))
	var snaps []string
	for deadline := time.Now().Add(5 * time.Minute); len(snaps) == 0; time.Sleep(time.Second) {
		all, _ := filepath.Glob(filepath.Join(nc.App.Dir, "*.snap"))
		snaps = slices.DeleteFunc(all, func(f string) bool { return filepath.Base(f) == fmt.Sprintf("%020d.snap", 1) })
		if time.Now().After(deadline) {
			t.Fatal("no snapshot")
		}
	}
	c.WaitHeight(0, c.Height(0)+3)
	top := c.Height(0) - 1
	info, _ := os.Stat(snaps[len(snaps)-1])
	t.Logf("snapshot %s, %d bytes; trusted block %d", filepath.Base(snaps[len(snaps)-1]), info.Size(), top)
	gb, err := genesis.Marshal(&g)
	if err != nil {
		t.Fatal(err)
	}
	gen := filepath.Join(t.TempDir(), "genesis.json")
	if err := os.WriteFile(gen, gb, 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(snapshot bool) (time.Duration, time.Duration, string) {
		cfg := config.DefaultRelay()
		cfg.Dir, cfg.Genesis = t.TempDir(), gen
		cfg.Anchors = []config.Anchor{{URL: c.URL(0)}}
		cfg.Light.TrustHeight, cfg.Light.TrustHash, cfg.Light.Snapshot = top, hex.EncodeToString(c.BlockHash(0, top)), snapshot
		cfg.Relay.Listen = "127.0.0.1:0"
		log := &logLines{}
		start := time.Now()
		r, err := Open(context.Background(), cfg, slog.New(log))
		if err != nil {
			t.Fatal(err)
		}
		opened := time.Since(start)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- r.Run(ctx) }()
		within(t, 5*time.Minute, "relay up", func() bool {
			select {
			case err := <-done:
				t.Fatalf("the relay stopped: %v", err)
			default:
			}
			return r.Up()
		})
		up := time.Since(start)
		cancel()
		<-done
		if log.has("started from a snapshot") != snapshot {
			t.Fatalf("snapshots %v: %v", snapshot, log.lines)
		}
		l, err := ledger.Open(filepath.Join(cfg.Dir, "ledger"), fold.Ed25519P256{})
		if err != nil {
			t.Fatal(err)
		}
		if l.Height() < uint64(top) {
			t.Fatalf("a relay at %d, below the trusted block %d", l.Height(), top)
		}
		c.WaitHeight(0, int64(l.Height())+1)
		if want, got := c.AppHash(0, int64(l.Height())+1), l.State().AppHash(); string(want) != string(got[:]) {
			t.Fatalf("the relay's state at %d is not the anchor's", l.Height())
		}
		return opened, up, fmt.Sprint(log.lines)
	}
	o1, u1, l1 := run(true)
	t.Logf("from a snapshot: Open %v, up %v; %s", o1.Round(time.Millisecond), u1.Round(time.Millisecond), l1)
	o2, u2, _ := run(false)
	t.Logf("from the genesis: Open %v, up %v", o2.Round(time.Millisecond), u2.Round(time.Millisecond))
}

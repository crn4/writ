package relayd

import (
	"context"
	"encoding/hex"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/anchor"
	"github.com/crn4/writ/anchor/anchortest"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/params"
)

func TestRelayBelowTheBaseStartsAgainFromASnapshot(t *testing.T) {
	if testing.Short() {
		t.Skip("runs CometBFT nodes")
	}
	short, err := anchortest.BuildTags(t.TempDir(), "../../anchor", "retainshort")
	if err != nil {
		t.Fatal(err)
	}
	root := anchortest.Key(t, "root")
	now := uint64(time.Now().Unix())
	g := genesis.Genesis{ChainID: anchortest.ChainID, Time: now, Params: params.Default(), Threshold: 1, RootKeys: []genesis.Key{genesis.KeyOf(anchortest.Pub(&root))}}
	tn := anchor.Testnet{Dir: t.TempDir(), Anchors: 1, Host: "127.0.0.1", BasePort: anchortest.FreeBase(t, 1), CommitMS: 300, Renewal: 1, Snapshots: 1, Keep: 2, SourceConns: 64}
	if err := tn.Generate(&g); err != nil {
		t.Fatal(err)
	}
	nc, err := anchor.LoadNodeConfig(tn.Home(0))
	if err != nil {
		t.Fatal(err)
	}
	nc.App.Retain, nc.App.RetainSeconds = true, 4
	if err := anchor.SaveNodeConfig(tn.Home(0), &nc); err != nil {
		t.Fatal(err)
	}
	c := anchortest.Attach(t, short, tn, g)
	c.Root, c.Time = root, now
	c.Start(0)
	c.WaitHeight(0, 3)
	counter := uint64(0)
	grant := func() {
		counter++
		k := anchortest.Key(t, fmt.Sprintf("admin %d", counter))
		c.Submit(0, c.Grant(&k, counter))
	}
	for range 3 {
		grant()
	}
	c.WaitHeight(0, c.Height(0)+2)
	gb, err := genesis.Marshal(&g)
	if err != nil {
		t.Fatal(err)
	}
	gen := filepath.Join(t.TempDir(), "genesis.json")
	if err := os.WriteFile(gen, gb, 0o600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	run := func(trusted int64, failing bool) *logLines {
		cfg := config.DefaultRelay()
		cfg.Dir, cfg.Genesis = dir, gen
		cfg.Anchors = []config.Anchor{{URL: c.URL(0)}}
		cfg.Light.TrustHeight, cfg.Light.TrustHash = trusted, hex.EncodeToString(c.BlockHash(0, trusted))
		cfg.Light.ClockDrift, cfg.Light.Snapshot = config.Duration(60*time.Second), true
		cfg.Freshness.TTL, cfg.Freshness.Slack, cfg.Freshness.Timeout = config.Duration(8*time.Second), config.Duration(12*time.Second), config.Duration(2*time.Second)
		cfg.Freshness.Lag = config.Duration(8 * time.Second)
		cfg.Loop.Tick, cfg.Loop.Step = config.Duration(300*time.Millisecond), config.Duration(2*time.Second)
		cfg.Relay.Listen = "127.0.0.1:0"
		if failing {
			cfg.Light.MaxSnapshot = 1
		}
		log := &logLines{}
		r, err := Open(context.Background(), cfg, slog.New(log))
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- r.Run(ctx) }()
		if failing {
			time.Sleep(2 * time.Second)
		} else {
			within(t, 60*time.Second, "relay up", r.Up)
		}
		cancel()
		<-done
		return log
	}
	first := c.Height(0) - 1
	run(first, false)
	l, err := ledger.Open(filepath.Join(dir, "ledger"), fold.Ed25519P256{})
	if err != nil {
		t.Fatal(err)
	}
	old := l.Height()
	deadline := time.Now().Add(90 * time.Second)
	for {
		st, err := c.Client(0).Status(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if st.SyncInfo.EarliestBlockHeight > int64(old)+1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the anchor kept the blocks above the relay's ledger at %d: base %d", old, st.SyncInfo.EarliestBlockHeight)
		}
		grant()
		time.Sleep(time.Second)
	}
	c.WaitHeight(0, c.Height(0)+1)
	stuck := c.Height(0) - 1
	if log := run(stuck, true); !log.has("the anchors no longer hold the blocks above the ledger") || log.has("started from a snapshot") {
		t.Fatalf("the first start below the base with a snapshot it cannot take: %v", log.lines)
	}
	if log := run(stuck, true); !log.has("the anchors no longer hold the blocks above the ledger") {
		t.Fatalf("a snapshot that failed without a crash is not tried at the next start: %v", log.lines)
	}
	if err := os.WriteFile(filepath.Join(dir, "ledger.stranded"), []byte(fmt.Sprintf("%d:%s\n", stuck, hex.EncodeToString(c.BlockHash(0, stuck)))), 0o600); err != nil {
		t.Fatal(err)
	}
	if log := run(stuck, true); log.has("the anchors no longer hold the blocks above the ledger") {
		t.Fatalf("an attempt the client died in is tried again for the same trusted block: %v", log.lines)
	}
	grant()
	c.WaitHeight(0, c.Height(0)+2)
	log := run(c.Height(0)-1, false)
	if !log.has("the anchors no longer hold the blocks above the ledger") || !log.has("started from a snapshot") {
		t.Fatalf("the relay below the base did not start again from a snapshot: %v", log.lines)
	}
	if _, err := os.Stat(filepath.Join(dir, "ledger", ledger.SnapshotFile)); err != nil {
		t.Fatal(err)
	}
	dir = t.TempDir()
	log = run(c.Height(0)-1, true)
	if n := slices.IndexFunc(log.lines, func(l string) bool { return strings.HasPrefix(l, "the anchors no longer hold") }); n >= 0 {
		t.Fatalf("a new relay whose snapshot start failed tried it again in the same start: %v", log.lines)
	}
}

func TestRelayAboveItsLedgerClimbsWhileTheBlocksAreHeld(t *testing.T) {
	if testing.Short() {
		t.Skip("runs CometBFT nodes")
	}
	root := anchortest.Key(t, "root")
	now := uint64(time.Now().Unix())
	g := genesis.Genesis{ChainID: anchortest.ChainID, Time: now, Params: params.Default(), Threshold: 1, RootKeys: []genesis.Key{genesis.KeyOf(anchortest.Pub(&root))}}
	tn := anchor.Testnet{Dir: t.TempDir(), Anchors: 1, Host: "127.0.0.1", BasePort: anchortest.FreeBase(t, 1), CommitMS: 300, Renewal: 1, Snapshots: 1, Keep: 64, SourceConns: 64}
	if err := tn.Generate(&g); err != nil {
		t.Fatal(err)
	}
	c := anchortest.Attach(t, anchorBin, tn, g)
	c.Root, c.Time = root, now
	c.Start(0)
	c.WaitHeight(0, 3)
	for i := range 6 {
		k := anchortest.Key(t, fmt.Sprintf("admin %d", i))
		c.Submit(0, c.Grant(&k, uint64(i+1)))
		if i == 2 {
			c.WaitHeight(0, c.Height(0)+2)
		}
	}
	gb, err := genesis.Marshal(&g)
	if err != nil {
		t.Fatal(err)
	}
	gen := filepath.Join(t.TempDir(), "genesis.json")
	if err := os.WriteFile(gen, gb, 0o600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	run := func(trusted int64) *logLines {
		cfg := config.DefaultRelay()
		cfg.Dir, cfg.Genesis = dir, gen
		cfg.Anchors = []config.Anchor{{URL: c.URL(0)}}
		cfg.Light.TrustHeight, cfg.Light.TrustHash = trusted, hex.EncodeToString(c.BlockHash(0, trusted))
		cfg.Light.ClockDrift, cfg.Light.Snapshot = config.Duration(60*time.Second), true
		cfg.Freshness.TTL, cfg.Freshness.Slack, cfg.Freshness.Timeout = config.Duration(8*time.Second), config.Duration(12*time.Second), config.Duration(2*time.Second)
		cfg.Freshness.Lag = config.Duration(8 * time.Second)
		cfg.Loop.Tick, cfg.Loop.Step = config.Duration(300*time.Millisecond), config.Duration(2*time.Second)
		cfg.Relay.Listen = "127.0.0.1:0"
		log := &logLines{}
		r, err := Open(context.Background(), cfg, slog.New(log))
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- r.Run(ctx) }()
		within(t, 60*time.Second, "relay up", r.Up)
		cancel()
		<-done
		return log
	}
	run(4)
	c.WaitHeight(0, c.Height(0)+1)
	log := run(c.Height(0) - 1)
	if log.has("the anchors no longer hold the blocks above the ledger") || log.has("started from a snapshot") {
		t.Fatalf("a relay whose blocks are held started again from a snapshot: %v", log.lines)
	}
}

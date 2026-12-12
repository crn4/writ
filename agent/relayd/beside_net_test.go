package relayd

import (
	"context"
	"encoding/hex"
	"errors"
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
	"github.com/crn4/writ/follow"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/op"
)

func (l *logLines) mentions(sub string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.ContainsFunc(l.lines, func(s string) bool { return strings.Contains(s, sub) })
}

func TestRelayBelowAnIncompatibleChangeOfTheAnchors(t *testing.T) {
	if testing.Short() {
		t.Skip("runs CometBFT nodes")
	}
	c := anchortest.NewTuned(t, anchorBin, 3, func(tn *anchor.Testnet) { tn.Snapshots, tn.Keep = 1, 64 })
	c.WaitHeight(0, 3)
	c.WaitTime(0, c.Upgrade(0, 1, 1))
	gb, err := genesis.Marshal(&c.G)
	if err != nil {
		t.Fatal(err)
	}
	gen := filepath.Join(t.TempDir(), "genesis.json")
	if err := os.WriteFile(gen, gb, 0o600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	run := func(trusted int64, up, snapshot bool, mode string) *logLines {
		cfg := config.DefaultRelay()
		cfg.Dir, cfg.Genesis = dir, gen
		cfg.Anchors = []config.Anchor{{URL: c.URL(0)}, {URL: c.URL(1)}, {URL: c.URL(2)}}
		cfg.Light.TrustHeight, cfg.Light.TrustHash = trusted, hex.EncodeToString(c.BlockHash(0, trusted))
		cfg.Light.ClockDrift, cfg.Light.Snapshot = config.Duration(60*time.Second), snapshot
		cfg.Light.SnapshotFor = config.Duration(20 * time.Second)
		cfg.Freshness.TTL, cfg.Freshness.Slack, cfg.Freshness.Timeout = config.Duration(8*time.Second), config.Duration(12*time.Second), config.Duration(2*time.Second)
		cfg.Freshness.Lag, cfg.Freshness.LogEvery = config.Duration(8*time.Second), config.Duration(time.Second)
		cfg.Loop.Tick, cfg.Loop.Step = config.Duration(300*time.Millisecond), config.Duration(2*time.Second)
		cfg.Relay.Listen = "127.0.0.1:0"
		switch mode {
		case "large":
			cfg.Light.MaxSnapshot = 1
		case "busy", "tried":
			cfg.Light.SnapshotFor, cfg.Light.BesideRounds = config.Duration(time.Millisecond), 2
		}
		if mode != "" {
			cfg.Loop.Tick, cfg.Loop.Step = config.Duration(50*time.Millisecond), config.Duration(100*time.Millisecond)
		}
		cfg.Light.StrandedPause = config.Duration(1500 * time.Millisecond)
		log := &logLines{}
		r, err := Open(context.Background(), cfg, slog.New(log))
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- r.Run(ctx) }()
		if mode != "" {
			select {
			case err := <-done:
				if !errors.Is(err, follow.ErrStranded) {
					t.Fatalf("a relay below the change whose anchors gave no snapshot stopped with %v: %v", err, log.lines)
				}
			case <-time.After(60 * time.Second):
				t.Fatalf("a relay below the change whose anchors gave no snapshot kept running: %v", log.lines)
			}
			cancel()
			return log
		}
		if up {
			within(t, 60*time.Second, "relay up", r.Up)
		} else {
			time.Sleep(15 * time.Second)
			if r.Up() {
				t.Fatalf("the relay is up below the change: %v", log.lines)
			}
			select {
			case err := <-done:
				t.Fatalf("the relay stopped below the change: %v: %v", err, log.lines)
			default:
			}
		}
		cancel()
		<-done
		return log
	}
	run(c.Height(0)-1, true, true, "")
	c.WaitHeight(0, c.Height(0)+2)
	var keys []op.ValidatorKey
	for _, i := range []int{1, 2} {
		raw, err := hex.DecodeString(c.G.Anchors[i].Validator)
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, op.ValidatorKey(raw))
	}
	rv, err := op.NewValidators(keys...)
	if err != nil {
		t.Fatal(err)
	}
	o := op.Op{Counter: 2, Kind: op.KindAnchorSet}
	o.Body.AnchorSet = op.AnchorSet{Remove: rv}
	h := c.Submit(0, c.Sign(&o, true))
	c.WaitHeight(0, h+2)
	c.Kill(1)
	c.Kill(2)
	c.WaitHeight(0, h+4)
	above := c.Height(0) - 1
	if log := run(above, false, false, ""); log.has("started from a snapshot") || log.has("no ledger taken") || !log.mentions("a trusted block above the change") {
		t.Fatalf("a relay without snapshots given a trusted block above the change: %v", log.lines)
	}
	if log := run(h-1, false, true, ""); !log.has("started from a snapshot beside the ledger below the trusted block") || !log.mentions("a trusted block above the change") {
		t.Fatalf("a relay given a trusted block below the change: %v", log.lines)
	}
	if log := run(above, false, true, "large"); !log.has("no ledger taken from a snapshot; the ledger stays below the trusted block") {
		t.Fatalf("a relay whose snapshot is too large given a trusted block above the change: %v", log.lines)
	}
	if log := run(above, false, true, "busy"); !log.has("no ledger taken from a snapshot; the ledger stays below the trusted block") {
		t.Fatalf("a relay whose anchors gave no snapshot given a trusted block above the change: %v", log.lines)
	}
	if err := os.WriteFile(filepath.Join(dir, "ledger.tried"), []byte(fmt.Sprintf("%d:%s:0:true\n", above, hex.EncodeToString(c.BlockHash(0, above)))), 0o600); err != nil {
		t.Fatal(err)
	}
	if log := run(above, false, true, "tried"); !log.has("the last attempt to take a ledger from a snapshot did not finish") {
		t.Fatalf("a relay after an attempt it died in: %v", log.lines)
	}
	if err := os.WriteFile(filepath.Join(dir, "fresh"), []byte("damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	if log := run(above, true, true, ""); !log.has("started from a snapshot beside the ledger below the trusted block") || !log.has("the saved freshness round is damaged") {
		t.Fatalf("a relay with a damaged freshness file given a trusted block above the change: %v", log.lines)
	}
	if log := run(above-1, true, true, ""); !log.has("the trusted block is not the one the ledger was built under") || !log.has("started from a snapshot beside the ledger below the trusted block") {
		t.Fatalf("a relay replayed from the genesis below the change: %v", log.lines)
	}
}

package relayd

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/anchor"
	"github.com/crn4/writ/anchor/anchortest"
	"github.com/crn4/writ/follow"
	"github.com/crn4/writ/genesis"
)

func TestRelayGivenAnotherBlockAtItsTrustedHeightDownloadsOnce(t *testing.T) {
	if testing.Short() {
		t.Skip("runs CometBFT nodes")
	}
	c := anchortest.NewTuned(t, anchorBin, 1, func(tn *anchor.Testnet) { tn.Snapshots, tn.Keep = 1, 64 })
	c.WaitHeight(0, 3)
	for i := range 3 {
		k := anchortest.Key(t, fmt.Sprintf("admin %d", i))
		c.Submit(0, c.Grant(&k, uint64(i+1)))
	}
	c.WaitHeight(0, c.Height(0)+2)
	gb, err := genesis.Marshal(&c.G)
	if err != nil {
		t.Fatal(err)
	}
	gen := filepath.Join(t.TempDir(), "genesis.json")
	if err := os.WriteFile(gen, gb, 0o600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	run := func(trusted int64, hash string, up, dead bool) *logLines {
		cfg := config.DefaultRelay()
		cfg.Dir, cfg.Genesis = dir, gen
		cfg.Anchors = []config.Anchor{{URL: c.URL(0)}}
		if dead {
			cfg.Anchors = append(cfg.Anchors, config.Anchor{URL: "https://127.0.0.1:1"})
		}
		cfg.Light.StrandedPause = config.Duration(200 * time.Millisecond)
		cfg.Light.TrustHeight, cfg.Light.TrustHash = trusted, hash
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
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- r.Run(ctx) }()
		if up {
			within(t, 60*time.Second, "relay up", r.Up)
		} else {
			select {
			case err := <-done:
				if errors.Is(err, follow.ErrStranded) {
					t.Fatalf("a relay given another block at its trusted height stopped for a snapshot: %v", log.lines)
				}
				return log
			case <-time.After(5 * time.Second):
			}
		}
		cancel()
		<-done
		return log
	}
	first := c.Height(0) - 1
	run(first, hex.EncodeToString(c.BlockHash(0, first)), true, false)
	c.WaitHeight(0, c.Height(0)+4)
	top := c.Height(0) - 1
	h := c.BlockHash(0, top)
	h[0] ^= 1
	wrong := hex.EncodeToString(h)
	const refused = "an earlier start refused this trusted block from a snapshot"
	for range 2 {
		log := run(top, wrong, false, true)
		if !log.has("no ledger taken from a snapshot") || log.has(refused) || log.has("no snapshot taken yet; asking the anchors again") {
			t.Fatalf("a start given another block at its trusted height by one anchor of two: %v", log.lines)
		}
		if _, err := os.Stat(filepath.Join(dir, "ledger.refused")); !os.IsNotExist(err) {
			t.Fatalf("one anchor of two recorded a refusal: %v", err)
		}
	}
	if log := run(top, wrong, false, false); !log.has("no ledger taken from a snapshot") || log.has(refused) {
		t.Fatalf("the first start given another block at its trusted height: %v", log.lines)
	}
	if _, err := os.Stat(filepath.Join(dir, "ledger.refused")); err != nil {
		t.Fatalf("the refusal is not recorded: %v", err)
	}
	if log := run(top, wrong, false, false); !log.has(refused) || log.has("no ledger taken from a snapshot") {
		t.Fatalf("the next start given the same block took a snapshot again: %v", log.lines)
	}
	c.WaitHeight(0, c.Height(0)+2)
	right := c.Height(0) - 1
	if log := run(right, hex.EncodeToString(c.BlockHash(0, right)), true, false); !log.has("started from a snapshot beside the ledger below the trusted block") {
		t.Fatalf("a start given another trusted block: %v", log.lines)
	}
	if _, err := os.Stat(filepath.Join(dir, "ledger.refused")); !os.IsNotExist(err) {
		t.Fatalf("the refusal of another trusted block stays: %v", err)
	}
}

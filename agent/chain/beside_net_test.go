package chain

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/anchor"
	"github.com/crn4/writ/anchor/anchortest"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/follow"
	"github.com/crn4/writ/gate"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/ledger"
)

func TestAStartWhoseSwapCannotPutTheLedgerBackFails(t *testing.T) {
	if testing.Short() {
		t.Skip("runs a CometBFT anchor")
	}
	c := anchortest.NewTuned(t, anchortest.BuildTemp(t, ""), 1, func(tn *anchor.Testnet) { tn.Snapshots, tn.Keep = 1, 64 })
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
	dir := t.TempDir()
	gen := filepath.Join(dir, "genesis.json")
	if err := os.WriteFile(gen, gb, 0o600); err != nil {
		t.Fatal(err)
	}
	d := config.Default()
	d.Light.TrustHeight, d.Light.TrustHash, d.Light.Snapshot = 2, hex.EncodeToString(c.BlockHash(0, 2)), false
	p := Params{Genesis: gen, Dir: filepath.Join(dir, "chain"), Anchors: []config.Anchor{{URL: c.URL(0)}}, Light: d.Light, Freshness: d.Freshness}
	if _, err := Open(context.Background(), p, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	top := c.Height(0) - 1
	p.Light.Snapshot, p.Light.TrustHeight, p.Light.TrustHash = true, top, hex.EncodeToString(c.BlockHash(0, top))
	ledgerDir := filepath.Join(p.Dir, "ledger")
	replaceLedger = func(from, to string) error {
		if err := os.Rename(to, to+".old"); err != nil {
			return err
		}
		return ledger.ErrSwap
	}
	t.Cleanup(func() { replaceLedger = ledger.Replace })
	var buf bytes.Buffer
	if _, err := Open(context.Background(), p, slog.New(slog.NewTextHandler(&buf, nil))); !errors.Is(err, ledger.ErrSwap) {
		t.Fatalf("a start whose swap could not put the ledger back: %v\n%s", err, buf.String())
	}
	if _, err := os.Stat(filepath.Join(ledgerDir+".old", ledger.GenesisFile)); err != nil {
		t.Fatal(err)
	}
	replaceLedger = ledger.Replace
	buf.Reset()
	ch, err := Open(context.Background(), p, slog.New(slog.NewTextHandler(&buf, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "a replacement of the ledger was cut short") || !strings.Contains(buf.String(), "started from a snapshot beside") || ch.Ledger.Height() != uint64(top) || ch.strandable {
		t.Fatalf("the start after a failed swap: ledger %d, strandable %v\n%s", ch.Ledger.Height(), ch.strandable, buf.String())
	}
}

func TestAStartBesideByAClockSetBackIsRefusedByThePulse(t *testing.T) {
	if testing.Short() {
		t.Skip("runs a CometBFT anchor")
	}
	const trust = 30 * time.Second
	c := anchortest.NewTuned(t, anchortest.BuildTemp(t, ""), 1, func(tn *anchor.Testnet) { tn.Snapshots, tn.Keep = 1, 64 })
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
	dir := t.TempDir()
	gen := filepath.Join(dir, "genesis.json")
	if err := os.WriteFile(gen, gb, 0o600); err != nil {
		t.Fatal(err)
	}
	d := config.Default()
	d.Light.TrustHeight, d.Light.TrustHash, d.Light.Snapshot = 2, hex.EncodeToString(c.BlockHash(0, 2)), false
	d.Light.TrustPeriod = config.Duration(trust)
	d.Freshness.TTL, d.Freshness.Slack, d.Freshness.Timeout = config.Duration(8*time.Second), config.Duration(12*time.Second), config.Duration(2*time.Second)
	d.Freshness.Lag, d.Freshness.Window = config.Duration(8*time.Second), config.Duration(10*time.Second)
	p := Params{Genesis: gen, Dir: filepath.Join(dir, "chain"), Anchors: []config.Anchor{{URL: c.URL(0)}}, Light: d.Light, Freshness: d.Freshness}
	if _, err := Open(context.Background(), p, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	top := c.Height(0) - 1
	b, err := c.Client(0).Block(context.Background(), &top)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Until(b.Block.Time.Add(trust + 2*time.Second)))
	p.Light.Snapshot, p.Light.TrustHeight, p.Light.TrustHash = true, top, hex.EncodeToString(b.BlockID.Hash)
	p.Wall = func() time.Time { return time.Now().Add(-trust) }
	var buf bytes.Buffer
	ch, err := Open(context.Background(), p, slog.New(slog.NewTextHandler(&buf, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if ch.Ledger.Height() != uint64(top) || !strings.Contains(buf.String(), "started from a snapshot beside") {
		t.Fatalf("the clock set back did not let the start take the trusted block: ledger %d, trusted %d\n%s", ch.Ledger.Height(), top, buf.String())
	}
	anchors, err := gate.Anchors(ch.Ledger.State())
	if err != nil {
		t.Fatal(err)
	}
	ok, err := ch.Round(context.Background(), anchors, ch.Ledger.Height)
	st, refusal := ch.Pinned.Standing()
	if ok || st != follow.Refused || !errors.Is(refusal, follow.ErrOld) {
		t.Fatalf("a trusted block older than the trusting period by the pulse: round %v %v, standing %v %v", ok, err, st, refusal)
	}
}

func TestAStartBesideWithTheClockBehindIsStrandable(t *testing.T) {
	if testing.Short() {
		t.Skip("runs a CometBFT anchor")
	}
	c := anchortest.NewTuned(t, anchortest.BuildTemp(t, ""), 1, func(tn *anchor.Testnet) { tn.Snapshots, tn.Keep = 1, 64 })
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
	dir := t.TempDir()
	gen := filepath.Join(dir, "genesis.json")
	if err := os.WriteFile(gen, gb, 0o600); err != nil {
		t.Fatal(err)
	}
	d := config.Default()
	d.Light.TrustHeight, d.Light.TrustHash, d.Light.Snapshot = 2, hex.EncodeToString(c.BlockHash(0, 2)), false
	d.Light.RetryPause, d.Light.RetryMax = config.Duration(10*time.Millisecond), config.Duration(20*time.Millisecond)
	p := Params{Genesis: gen, Dir: filepath.Join(dir, "chain"), Anchors: []config.Anchor{{URL: c.URL(0)}}, Light: d.Light, Freshness: d.Freshness}
	if _, err := Open(context.Background(), p, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	top := c.Height(0) - 1
	p.Light.Snapshot, p.Light.TrustHeight, p.Light.TrustHash = true, top, hex.EncodeToString(c.BlockHash(0, top))
	p.Wall = func() time.Time { return time.Now().Add(-time.Hour) }
	var buf bytes.Buffer
	ch, err := Open(context.Background(), p, slog.New(slog.NewTextHandler(&buf, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if !ch.strandable || ch.Ledger.Height() == uint64(top) || strings.Contains(buf.String(), "asking the anchors again") {
		t.Fatalf("a start beside the ledger with the clock behind: strandable %v, ledger %d\n%s", ch.strandable, ch.Ledger.Height(), buf.String())
	}
}

func TestAStartBesideOnUnknownRulesIsStrandable(t *testing.T) {
	if testing.Short() {
		t.Skip("runs a CometBFT anchor")
	}
	c := anchortest.NewTuned(t, anchortest.BuildTemp(t, "testrulesnext"), 1, func(tn *anchor.Testnet) { tn.Snapshots, tn.Keep = 1, 64 })
	c.WaitHeight(0, 3)
	gb, err := genesis.Marshal(&c.G)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	gen := filepath.Join(dir, "genesis.json")
	if err := os.WriteFile(gen, gb, 0o600); err != nil {
		t.Fatal(err)
	}
	d := config.Default()
	d.Light.TrustHeight, d.Light.TrustHash, d.Light.Snapshot = 2, hex.EncodeToString(c.BlockHash(0, 2)), false
	d.Light.RetryPause, d.Light.RetryMax = config.Duration(10*time.Millisecond), config.Duration(20*time.Millisecond)
	p := Params{Genesis: gen, Dir: filepath.Join(dir, "chain"), Anchors: []config.Anchor{{URL: c.URL(0)}}, Light: d.Light, Freshness: d.Freshness}
	if _, err := Open(context.Background(), p, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	for v := uint64(1); v <= fold.Rules+1; v++ {
		c.WaitTime(0, c.Upgrade(0, v, v))
	}
	c.WaitHeight(0, c.Height(0)+3)
	top := c.Height(0) - 1
	p.Light.Snapshot, p.Light.TrustHeight, p.Light.TrustHash = true, top, hex.EncodeToString(c.BlockHash(0, top))
	var buf bytes.Buffer
	ch, err := Open(context.Background(), p, slog.New(slog.NewTextHandler(&buf, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if !ch.strandable || ch.fails != 1 || ch.Ledger.Height() == uint64(top) || !strings.Contains(buf.String(), "no ledger taken from a snapshot: it runs rules this release does not implement") {
		t.Fatalf("a start beside the ledger on unknown rules: strandable %v, ledger %d\n%s", ch.strandable, ch.Ledger.Height(), buf.String())
	}
}

func TestANodeBelowUnknownRulesWhoseAnchorsKeepTheBlocksShowsItAndStops(t *testing.T) {
	if testing.Short() {
		t.Skip("runs a CometBFT anchor")
	}
	c := anchortest.NewTuned(t, anchortest.BuildTemp(t, "testrulesnext"), 1, func(tn *anchor.Testnet) { tn.Snapshots, tn.Keep = 1, 64 })
	c.WaitHeight(0, 3)
	gb, err := genesis.Marshal(&c.G)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	gen := filepath.Join(dir, "genesis.json")
	if err := os.WriteFile(gen, gb, 0o600); err != nil {
		t.Fatal(err)
	}
	d := config.Default()
	d.Light.TrustHeight, d.Light.TrustHash, d.Light.Snapshot = 2, hex.EncodeToString(c.BlockHash(0, 2)), false
	d.Light.RetryPause, d.Light.RetryMax = config.Duration(10*time.Millisecond), config.Duration(20*time.Millisecond)
	d.Light.StrandedPause, d.Light.StrandedPauseMax = config.Duration(time.Second), config.Duration(2*time.Second)
	p := Params{Genesis: gen, Dir: filepath.Join(dir, "chain"), Anchors: []config.Anchor{{URL: c.URL(0)}}, Light: d.Light, Freshness: d.Freshness}
	if _, err := Open(context.Background(), p, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	for v := uint64(1); v <= fold.Rules+1; v++ {
		c.WaitTime(0, c.Upgrade(0, v, v))
	}
	c.WaitHeight(0, c.Height(0)+3)
	top := c.Height(0) - 1
	p.Light.Snapshot, p.Light.TrustHeight, p.Light.TrustHash = true, top, hex.EncodeToString(c.BlockHash(0, top))
	var buf bytes.Buffer
	ch, err := Open(context.Background(), p, slog.New(slog.NewTextHandler(&buf, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if !ch.strandable || ch.NeedsUpdate() || ch.Ledger.Height() >= uint64(top) {
		t.Fatalf("the start: strandable %v, needs an update %v, ledger %d\n%s", ch.strandable, ch.NeedsUpdate(), ch.Ledger.Height(), buf.String())
	}
	anchors, err := gate.Anchors(ch.Ledger.State())
	if err != nil {
		t.Fatal(err)
	}
	var stopsAt int64
	deadline := time.Now().Add(90 * time.Second)
	for {
		ch.Round(context.Background(), anchors, ch.Ledger.Height)
		_, err := ch.Step(context.Background())
		if _, at := ch.Stranding(); at != 0 {
			stopsAt = at
		}
		if errors.Is(err, follow.ErrUpgrade) {
			t.Fatalf("a step gave the unknown rules as its error: %v", err)
		}
		if errors.Is(err, follow.ErrStranded) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no stop: step %v, needs an update %v, stop at %d\n%s", err, ch.NeedsUpdate(), stopsAt, buf.String())
		}
		time.Sleep(100 * time.Millisecond)
	}
	if st, _ := ch.Pinned.Standing(); st != follow.Pending || !ch.NeedsUpdate() || stopsAt == 0 || ch.Ledger.Height() >= uint64(top) ||
		!strings.Contains(buf.String(), "run rules this release does not implement; install a newer writ") {
		t.Fatalf("the stop: standing %v, needs an update %v, stop at %d, ledger %d\n%s", st, ch.NeedsUpdate(), stopsAt, ch.Ledger.Height(), buf.String())
	}
}

func TestRestartsBesideOnUnknownRulesTakeOneSnapshotPerTerm(t *testing.T) {
	if testing.Short() {
		t.Skip("runs a CometBFT anchor")
	}
	c := anchortest.NewTuned(t, anchortest.BuildTemp(t, "testrulesnext"), 1, func(tn *anchor.Testnet) { tn.Snapshots, tn.Keep = 1, 64 })
	c.WaitHeight(0, 3)
	gb, err := genesis.Marshal(&c.G)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	gen := filepath.Join(dir, "genesis.json")
	if err := os.WriteFile(gen, gb, 0o600); err != nil {
		t.Fatal(err)
	}
	d := config.Default()
	d.Light.TrustHeight, d.Light.TrustHash, d.Light.Snapshot = 2, hex.EncodeToString(c.BlockHash(0, 2)), false
	d.Light.RetryPause, d.Light.RetryMax = config.Duration(10*time.Millisecond), config.Duration(20*time.Millisecond)
	var dials atomic.Int32
	dialer := &net.Dialer{}
	p := Params{Genesis: gen, Dir: filepath.Join(dir, "chain"), Anchors: []config.Anchor{{URL: c.URL(0)}}, Light: d.Light, Freshness: d.Freshness,
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dials.Add(1)
			return dialer.DialContext(ctx, network, addr)
		}}
	if _, err := Open(context.Background(), p, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	for v := uint64(1); v <= fold.Rules+1; v++ {
		c.WaitTime(0, c.Upgrade(0, v, v))
	}
	c.WaitHeight(0, c.Height(0)+3)
	top := c.Height(0) - 1
	p.Light.Snapshot, p.Light.TrustHeight, p.Light.TrustHash = true, top, hex.EncodeToString(c.BlockHash(0, top))
	start := func(i int) string {
		t.Helper()
		var buf bytes.Buffer
		dials.Store(0)
		ch, err := Open(context.Background(), p, slog.New(slog.NewTextHandler(&buf, nil)))
		if err != nil {
			t.Fatalf("start %d: %v\n%s", i, err, buf.String())
		}
		if ch.Ledger.Height() == uint64(top) || !ch.strandable {
			t.Fatalf("start %d took a ledger under unknown rules or cannot stop for its supervisor: strandable %v", i, ch.strandable)
		}
		return fmt.Sprintf("%d dials\n%s", dials.Load(), buf.String())
	}
	log := start(0)
	if dials.Load() == 0 || !strings.Contains(log, "no ledger taken from a snapshot: it runs rules this release does not implement") {
		t.Fatalf("the first start: %s", log)
	}
	for i := 1; i <= 3; i++ {
		if log := start(i); dials.Load() != 0 || !strings.Contains(log, "an earlier start refused this trusted block") {
			t.Fatalf("a restart within the term asked an anchor before it followed: %s", log)
		}
	}
}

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
	"testing"
	"time"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/follow"
	"github.com/crn4/writ/gate"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/ledger"
)

func TestAnInterruptedReplacementOfTheLedgerIsSettled(t *testing.T) {
	g := testGenesis()
	gb, err := genesis.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		ledger   bool
		restored bool
	}{
		{"killed after the old ledger was moved aside", false, true},
		{"killed before the old ledger was removed", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			gen := filepath.Join(dir, "genesis.json")
			if err := os.WriteFile(gen, gb, 0o600); err != nil {
				t.Fatal(err)
			}
			ledgerDir := filepath.Join(dir, "chain", "ledger")
			if err := os.MkdirAll(filepath.Dir(ledgerDir), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := ledger.Init(ledgerDir+".old", g); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(ledgerDir+".old", "id"), []byte("old"), 0o600); err != nil {
				t.Fatal(err)
			}
			if tc.ledger {
				if err := ledger.Init(ledgerDir, g); err != nil {
					t.Fatal(err)
				}
			} else if err := os.MkdirAll(ledgerDir+".new", 0o700); err != nil {
				t.Fatal(err)
			}
			d := config.Default()
			d.Light.TrustHeight, d.Light.TrustHash, d.Light.Snapshot = 1, hex.EncodeToString(make([]byte, 32)), false
			var buf bytes.Buffer
			if _, err := Open(context.Background(), Params{Genesis: gen, Dir: filepath.Join(dir, "chain"), Anchors: []config.Anchor{{URL: "https://192.0.2.1:26660"}}, Light: d.Light, Freshness: d.Freshness},
				slog.New(slog.NewTextHandler(&buf, nil))); err != nil {
				t.Fatalf("%v\n%s", err, buf.String())
			}
			for _, left := range []string{ledgerDir + ".old", ledgerDir + ".new"} {
				if _, err := os.Lstat(left); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("%s is left: %v\n%s", left, err, buf.String())
				}
			}
			id, _ := os.ReadFile(filepath.Join(ledgerDir, "id"))
			if (string(id) == "old") != tc.restored || strings.Contains(buf.String(), "a replacement of the ledger was cut short") != tc.restored {
				t.Fatalf("the ledger is %q:\n%s", id, buf.String())
			}
		})
	}
}

func TestABusyStartBesideKeepsTheLedger(t *testing.T) {
	g := testGenesis()
	gb, err := genesis.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	gen := filepath.Join(dir, "genesis.json")
	if err := os.WriteFile(gen, gb, 0o600); err != nil {
		t.Fatal(err)
	}
	hold, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Close()
	d := config.Default()
	d.Light.TrustHeight, d.Light.TrustHash, d.Light.Snapshot = 5, hex.EncodeToString(make([]byte, 32)), false
	d.Light.SnapshotFor, d.Light.Timeout = config.Duration(300*time.Millisecond), config.Duration(time.Minute)
	d.Light.StrandedPause = config.Duration(50 * time.Millisecond)
	d.Light.RetryPause, d.Light.RetryMax = config.Duration(50*time.Millisecond), config.Duration(100*time.Millisecond)
	p := Params{Genesis: gen, Dir: filepath.Join(dir, "chain"), Anchors: []config.Anchor{{URL: "https://" + hold.Addr().String()}}, Light: d.Light, Freshness: d.Freshness}
	if _, err := Open(context.Background(), p, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	p.Light.Snapshot = true
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var buf bytes.Buffer
	ch, err := Open(ctx, p, slog.New(slog.NewTextHandler(&buf, nil)))
	if err != nil || !strings.Contains(buf.String(), "no ledger taken from a snapshot; the ledger stays below the trusted block") ||
		strings.Count(buf.String(), "asking the anchors again") != p.Light.BesideRounds-1 || !ch.strandable {
		t.Fatalf("a start beside the ledger with busy anchors: %v\n%s", err, buf.String())
	}
	anchors, err := gate.Anchors(ch.Ledger.State())
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		ch.Round(ctx, anchors, ch.Ledger.Height)
		if _, err := ch.Step(ctx); errors.Is(err, follow.ErrStranded) {
			t.Fatalf("a node below its trusted block stopped while its anchors only time out: %v", err)
		}
	}
	if _, err := os.Stat(filepath.Join(p.Dir, "ledger", ledger.GenesisFile)); err != nil {
		t.Fatal(err)
	}
}

func TestNoteBelow(t *testing.T) {
	for _, tc := range []struct {
		err   error
		below bool
	}{
		{nil, false},
		{errors.New("down"), false},
		{follow.ErrPending, false},
		{follow.ErrBelowBase, true},
		{fmt.Errorf("climb: %w", follow.ErrBelowBase), true},
	} {
		var c Chain
		c.noteBelow(tc.err)
		if c.below.Load() != tc.below {
			t.Errorf("%v: below %v", tc.err, c.below.Load())
		}
	}
}

func TestNoteUpgrade(t *testing.T) {
	for _, tc := range []struct {
		err     error
		upgrade bool
	}{
		{nil, false},
		{errors.New("down"), false},
		{follow.ErrPending, false},
		{follow.ErrBelowBase, false},
		{errors.New(follow.ErrUpgrade.Error()), false},
		{fmt.Errorf("%w: %v", follow.ErrPending, follow.ErrUpgrade), false},
		{follow.ErrUpgrade, false},
		{fmt.Errorf("climb: %w", follow.ErrUpgrade), false},
		{fmt.Errorf("%w: %w", follow.ErrPending, follow.ErrUpgrade), true},
	} {
		var buf bytes.Buffer
		c := Chain{Live: &Live{Settings: LiveConfig{Log: slog.New(slog.NewTextHandler(&buf, nil))}}}
		c.noteUpgrade(tc.err)
		c.noteUpgrade(tc.err)
		if c.upgrade.Load() != tc.upgrade || c.below.Load() || strings.Count(buf.String(), "install a newer writ") != map[bool]int{true: 1}[tc.upgrade] {
			t.Errorf("%v: upgrade %v, below %v\n%s", tc.err, c.upgrade.Load(), c.below.Load(), buf.String())
		}
	}
}

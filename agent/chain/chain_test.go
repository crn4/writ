package chain

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/crn4/writ/agent/follow"
	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
)

func pub(seed string) op.PubKey {
	s := sha256.Sum256([]byte(seed))
	return op.PubKey{Alg: sig.Ed25519, Bytes: ed25519.NewKeyFromSeed(s[:]).Public().(ed25519.PublicKey)}
}

type down struct{}

func (down) Through(context.Context, int64, int64) (follow.Page, error) {
	return follow.Page{}, errors.New("down")
}

func testGenesis() *genesis.Genesis {
	return &genesis.Genesis{ChainID: "writ-test", Time: 1_800_000_000, Params: params.Default(), Threshold: 1,
		RootKeys: []genesis.Key{genesis.KeyOf(pub("root"))},
		Anchors:  []genesis.Anchor{{Validator: hex.EncodeToString(make([]byte, 32)), Freshness: genesis.KeyOf(pub("fresh"))}}}
}

func testLedger(t *testing.T) *ledger.Ledger {
	t.Helper()
	dir := t.TempDir()
	if err := ledger.Init(dir, testGenesis()); err != nil {
		t.Fatal(err)
	}
	l, err := ledger.Open(dir, fold.Ed25519P256{})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func testChain(t *testing.T, l *ledger.Ledger, root follow.Trust) *Chain {
	t.Helper()
	p, err := follow.NewPinned(l, root, []follow.Through{down{}}, time.Now, time.Hour, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	return &Chain{Ledger: l, Pinned: p, log: slog.New(slog.DiscardHandler), headPath: filepath.Join(t.TempDir(), headFile), published: l.Height()}
}

func TestSettlePublishesAnchorKeys(t *testing.T) {
	l := testLedger(t)
	c := testChain(t, l, follow.Trust{Height: 1})
	if _, err := c.Keys(); !errors.Is(err, ErrKeys) {
		t.Fatalf("keys before any publish: %v", err)
	}
	c.keys.Store(&[]fresh.Anchor{})
	if err := c.settle(); err != nil {
		t.Fatal(err)
	}
	if k, _ := c.Keys(); len(k) != 0 {
		t.Fatal("keys published without an applied block")
	}
	if err := l.Tick(1, l.Time()+1); err != nil {
		t.Fatal(err)
	}
	if err := c.settle(); err != nil {
		t.Fatal(err)
	}
	k, err := c.Keys()
	if err != nil || len(k) != 1 || k[0].ID != pub("fresh").ID() {
		t.Fatalf("keys after an applied block: %v %v", k, err)
	}
	if c.pinned, err = anchortls.Pinned([]genesis.Key{genesis.KeyOf(pub("fresh")), genesis.KeyOf(pub("next"))}); err != nil {
		t.Fatal(err)
	}
	if err := l.Tick(2, l.Time()+1); err != nil {
		t.Fatal(err)
	}
	if err := c.settle(); err != nil {
		t.Fatal(err)
	}
	if k, _ := c.Keys(); len(k) != 2 || k[1].ID != pub("next").ID() {
		t.Fatalf("keys with pinned ones: %v", k)
	}
}

func TestSettleSavesTheHead(t *testing.T) {
	l := testLedger(t)
	if err := l.Tick(1, l.Time()+1); err != nil {
		t.Fatal(err)
	}
	root := follow.Trust{Height: 1, Hash: [32]byte{7}}
	c := testChain(t, l, follow.Trust{Height: 2})
	if err := c.settle(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(c.headPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a head saved before one is trusted: %v", err)
	}
	if _, _, err := c.Trusted(); !errors.Is(err, follow.ErrBlock) {
		t.Fatalf("a trusted head before one is trusted: %v", err)
	}
	c = testChain(t, l, root)
	if err := c.settle(); err != nil {
		t.Fatal(err)
	}
	if got, err := follow.LoadSaved(c.headPath); err != nil || got != (follow.Saved{Root: root, Head: root}) {
		t.Fatalf("the saved head: %+v %v", got, err)
	}
	if h, hash, err := c.Trusted(); err != nil || h != 1 || hash != root.Hash {
		t.Fatalf("the trusted head: %d %x %v", h, hash, err)
	}
	if err := os.Remove(c.headPath); err != nil {
		t.Fatal(err)
	}
	if err := c.settle(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(c.headPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("an unchanged head is written again")
	}
	if err := l.Tick(2, l.Time()+1); err != nil {
		t.Fatal(err)
	}
	if err := c.settle(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(c.headPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a head below the ledger is saved")
	}
}

func TestBind(t *testing.T) {
	g := testGenesis()
	root := follow.Trust{Height: 1, Hash: [32]byte{7}}
	log := slog.New(slog.DiscardHandler)
	for _, tc := range []struct {
		name    string
		saved   []byte
		root    follow.Trust
		rebuilt bool
	}{
		{"no saved file", nil, root, false},
		{"the root the ledger was built under", (&follow.Saved{Root: root}).Append(nil), root, false},
		{"a root above the ledger", (&follow.Saved{Root: root}).Append(nil), follow.Trust{Height: 9}, false},
		{"another root not above the ledger", (&follow.Saved{Root: root}).Append(nil), follow.Trust{Height: 2, Hash: [32]byte{8}}, true},
		{"a damaged saved file", []byte{1, 2}, root, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			ld, head, fresh := filepath.Join(dir, "ledger"), filepath.Join(dir, headFile), filepath.Join(dir, freshFile)
			if err := os.WriteFile(fresh, []byte{1}, 0o600); err != nil {
				t.Fatal(err)
			}
			_, l, err := bind(ld, head, fresh, g, tc.root, log)
			if err != nil {
				t.Fatal(err)
			}
			if err := l.Tick(2, l.Time()+1); err != nil {
				t.Fatal(err)
			}
			if tc.saved != nil {
				if err := os.WriteFile(head, tc.saved, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			saved, l, err := bind(ld, head, fresh, g, tc.root, log)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(fresh); tc.rebuilt != errors.Is(err, os.ErrNotExist) {
				t.Fatalf("the saved freshness round after a rebuild %v: %v", tc.rebuilt, err)
			}
			if rebuilt := l.Height() == 0; rebuilt != tc.rebuilt {
				t.Fatalf("rebuilt %v, ledger at %d", rebuilt, l.Height())
			}
			if _, err := os.Stat(head); tc.rebuilt != errors.Is(err, os.ErrNotExist) && tc.saved != nil {
				t.Fatalf("the saved head after a rebuild: %v", err)
			}
			if !tc.rebuilt && tc.saved == nil && saved != (follow.Saved{Root: tc.root}) {
				t.Fatalf("no saved file does not bind the configured root: %+v", saved)
			}
			if tc.rebuilt && saved != (follow.Saved{}) {
				t.Fatalf("a rebuilt ledger keeps a saved head: %+v", saved)
			}
		})
	}
}

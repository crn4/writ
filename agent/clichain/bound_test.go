package clichain

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/crn4/writ/agent/follow"
	"github.com/crn4/writ/cli"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
)

func key(seed string) op.PubKey {
	s := sha256.Sum256([]byte(seed))
	return op.PubKey{Alg: sig.Ed25519, Bytes: ed25519.NewKeyFromSeed(s[:]).Public().(ed25519.PublicKey)}
}

func TestFollowRefusesAnUncheckableTrustedBlock(t *testing.T) {
	dir := t.TempDir()
	g := genesis.Genesis{ChainID: "writ-test", Time: 1_800_000_000, Params: params.Default(), Threshold: 1,
		RootKeys: []genesis.Key{genesis.KeyOf(key("root"))},
		Anchors:  []genesis.Anchor{{Validator: hex.EncodeToString(make([]byte, 32)), Freshness: genesis.KeyOf(key("fresh"))}}}
	if err := ledger.Init(dir, &g); err != nil {
		t.Fatal(err)
	}
	l, err := ledger.Open(dir, fold.Ed25519P256{})
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Tick(5, l.Time()+1); err != nil {
		t.Fatal(err)
	}
	built := follow.Trust{Height: 3, Hash: [32]byte{3}}
	head := filepath.Join(t.TempDir(), "head")
	k := &cli.Link{Head: head, RPC: []string{"https://127.0.0.1:1"}, TrustHeight: 4, TrustHash: [32]byte{4}, TrustPeriod: time.Hour,
		Timeout: 200 * time.Millisecond, Poll: 10 * time.Millisecond, MaxAnswer: 1 << 20, TLS: &tls.Config{}}
	for _, saved := range [][]byte{(&follow.Saved{Root: built}).Append(nil), {1, 2, 3}} {
		if err := os.WriteFile(head, saved, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := New().Follow(context.Background(), l, k, 0); !errors.Is(err, follow.ErrRebind) || errors.Is(err, cli.ErrUnreachable) {
			t.Fatalf("a trusted block below the home and not the one it was built under, saved %x: %v", saved, err)
		}
	}
	if err := os.Remove(head); err != nil {
		t.Fatal(err)
	}
	if _, err := New().Follow(context.Background(), l, k, 0); errors.Is(err, follow.ErrRebind) || !errors.Is(err, cli.ErrUnreachable) {
		t.Fatalf("no saved file takes the configured block: %v", err)
	}
}

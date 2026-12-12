package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/internal/osfile"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
)

func relayConfig(t *testing.T) (string, string) {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "relay")
	c := config.DefaultRelay()
	c.Dir, c.Genesis, c.Anchors = dir, filepath.Join(root, "missing-genesis.json"), []config.Anchor{{URL: "https://127.0.0.1:1"}}
	c.Light.TrustHeight, c.Light.TrustHash = 1, strings.Repeat("ab", 32)
	b, err := json.Marshal(&c)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "relay.json")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return path, dir
}

func TestSecondRelayRefused(t *testing.T) {
	path, dir := relayConfig(t)
	partial := filepath.Join(dir, "ledger")
	if err := os.MkdirAll(partial, 0o700); err != nil {
		t.Fatal(err)
	}
	unlock, err := osfile.Lock(filepath.Join(dir, lockFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := execute([]string{"run", "-config", path}); !errors.Is(err, errRunning) {
		t.Fatalf("a second relay on the same directory: %v", err)
	}
	if _, err := os.Lstat(partial); err != nil {
		t.Fatalf("the first relay's ledger directory: %v", err)
	}
	unlock()
	if err := execute([]string{"run", "-config", path}); err == nil || errors.Is(err, errRunning) {
		t.Fatalf("a relay alone on its directory: %v", err)
	}
	again, err := osfile.Lock(filepath.Join(dir, lockFile))
	if err != nil {
		t.Fatalf("the lock after the relay stopped: %v", err)
	}
	again()
}

func pubKey(t *testing.T) genesis.Key {
	t.Helper()
	k, err := sig.GenerateKey(sig.Ed25519, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := k.Public()
	o, err := op.NewPubKey(p.Alg(), p.AppendBytes(nil))
	if err != nil {
		t.Fatal(err)
	}
	return genesis.KeyOf(o)
}

func TestRelayHoldsTheLockWhileRunning(t *testing.T) {
	root := t.TempDir()
	g := genesis.Genesis{ChainID: "writ-relay-test", Time: uint64(time.Now().Unix()), Params: params.Default(), Threshold: 1,
		RootKeys: []genesis.Key{pubKey(t)},
		Anchors:  []genesis.Anchor{{Validator: "0100000000000000000000000000000000000000000000000000000000000000", Freshness: pubKey(t)}}}
	b, err := genesis.Marshal(&g)
	if err != nil {
		t.Fatal(err)
	}
	c := config.DefaultRelay()
	c.Dir, c.Genesis, c.Anchors = filepath.Join(root, "relay"), filepath.Join(root, "genesis.json"), []config.Anchor{{URL: "https://127.0.0.1:1"}}
	c.Light.TrustHeight, c.Light.TrustHash = 1, strings.Repeat("ab", 32)
	c.Relay.Listen = "127.0.0.1:0"
	if err := os.WriteFile(c.Genesis, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- run(ctx, c, slog.New(slog.NewTextHandler(io.Discard, nil))) }()
	deadline := time.Now().Add(20 * time.Second)
	for {
		if _, err := os.Lstat(filepath.Join(c.Dir, "ledger", "genesis.json")); err == nil {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("the relay stopped: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("the relay did not open its ledger")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, err := osfile.Lock(filepath.Join(c.Dir, lockFile)); !errors.Is(err, osfile.ErrBusy) {
		t.Fatalf("the lock while the relay runs: %v", err)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("the relay stopped with %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the relay did not stop")
	}
	unlock, err := osfile.Lock(filepath.Join(c.Dir, lockFile))
	if err != nil {
		t.Fatalf("the lock after the relay stopped: %v", err)
	}
	unlock()
}

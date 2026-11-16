package anchor

import (
	"bytes"
	stded25519 "crypto/ed25519"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	cmted25519 "github.com/cometbft/cometbft/crypto/ed25519"
	"github.com/cometbft/cometbft/libs/log"
	"github.com/cometbft/cometbft/privval"

	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/op"
)

func pvOf(t *testing.T, seed string) *privval.FilePV {
	s := sha256.Sum256([]byte(seed))
	dir := t.TempDir()
	return privval.NewFilePV(cmted25519.PrivKey(stded25519.NewKeyFromSeed(s[:])), filepath.Join(dir, "k.json"), filepath.Join(dir, "s.json"))
}

func removed(n *Node) bool {
	select {
	case <-n.Removed():
		return true
	default:
		return false
	}
}

func TestRemovedAnchorStopsAfterVotingForTheNextBlock(t *testing.T) {
	w := newNet(t, 7)
	pv := pvOf(t, "validator 3")
	v := validatorOf(&w.anchors[3])
	if !bytes.Equal(pv.Key.PubKey.Bytes(), v[:]) {
		t.Fatal("key mismatch")
	}
	other := key(t, "some other freshness key")
	n := &Node{App: w.app, resp: &responder{id: pub(&other).ID()}, gone: make(chan uint64, 1)}
	g := &signGate{pv: pv}
	pv.LastSignState.Height = w.app.height
	n.checkRemoved(g)
	if removed(n) {
		t.Fatal("a validator in the set with a foreign freshness key stopped")
	}
	w.block(w.anchorSet([]op.ValidatorKey{v}, nil, 1))
	h := w.app.height
	pv.LastSignState.Height = h + 1
	n.checkRemoved(g)
	if removed(n) {
		t.Fatal("stopped at the removing block")
	}
	w.block()
	n.checkRemoved(g)
	if removed(n) {
		t.Fatal("stopped at H+1 after voting for it")
	}
	w.block()
	n.checkRemoved(g)
	if !removed(n) {
		t.Fatal("not stopped at H+2")
	}
}

func TestRemovedAnchorRuleKeepsAnAddedAnchorReplayingFromGenesis(t *testing.T) {
	w := newNet(t, 4)
	nf := key(t, "added freshness")
	pv := pvOf(t, "added validator")
	var nv op.ValidatorKey
	copy(nv[:], pv.Key.PubKey.Bytes())
	res := w.block(w.anchorSet(nil, []op.Anchor{{Validator: nv, Freshness: pub(&nf)}}, 1, &nf))
	if !res.TxResults[0].IsOK() {
		t.Fatal(res.TxResults[0].Log)
	}
	w.block()
	w.block()
	w.block()
	pv.LastSignState.Height = w.app.height
	again := newApp(t, t.TempDir(), fold.Ed25519P256{})
	if _, err := again.InitChain(ctx, w.initRequest()); err != nil {
		t.Fatal(err)
	}
	n := &Node{App: again, resp: &responder{id: pub(&nf).ID()}, gone: make(chan uint64, 1)}
	n.checkRemoved(&signGate{pv: pv})
	if removed(n) {
		t.Fatal("an added anchor replaying from the genesis stopped")
	}
}

func TestRemovedAnchorRuleKeepsAValidatorReAddedWithANewFreshnessKey(t *testing.T) {
	w := newNet(t, 7)
	v3 := validatorOf(&w.anchors[3])
	nf := key(t, "new freshness 3")
	res := w.block(w.anchorSet([]op.ValidatorKey{v3}, nil, 1), w.anchorSet(nil, []op.Anchor{{Validator: v3, Freshness: pub(&nf)}}, 2, &nf))
	for i, r := range res.TxResults {
		if !r.IsOK() {
			t.Fatalf("op %d refused: %s", i, r.Log)
		}
	}
	pv := pvOf(t, "validator 3")
	pv.LastSignState.Height = w.app.height
	old := key(t, "freshness 3")
	n := &Node{App: w.app, resp: &responder{id: pub(&old).ID()}, gone: make(chan uint64, 1)}
	w.block()
	w.block()
	n.checkRemoved(&signGate{pv: pv})
	if removed(n) {
		t.Fatal("a validator still in the set, running with its old freshness key, counted as removed")
	}
}

func TestRemovedAnchorMarkerAndErase(t *testing.T) {
	home := t.TempDir()
	files := []string{filepath.Join(home, "config", "priv_validator_key.json"), filepath.Join(home, "config", "node_key.json"),
		filepath.Join(home, FreshnessFile), filepath.Join(home, "data", PulseClockFile)}
	state := filepath.Join(home, "data", "priv_validator_state.json")
	write := func() {
		for _, f := range append(slices.Clone(files), state) {
			if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(f, []byte("k"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	kept := func(what string) {
		t.Helper()
		for _, f := range files {
			if _, err := os.Stat(f); err != nil {
				t.Fatalf("%s: %s is gone: %v", what, f, err)
			}
		}
	}
	write()
	marker := filepath.Join(home, RemovedFile)
	for _, c := range []struct {
		name string
		put  func() error
	}{
		{"a directory", func() error { return os.MkdirAll(filepath.Join(marker, "old-logs"), 0o700) }},
		{"a file of something else", func() error { return os.WriteFile(marker, []byte("notes\n"), 0o600) }},
		{"a marker without a height", func() error { return os.WriteFile(marker, []byte(markerPrefix+"\n"), 0o600) }},
		{"a bare height", func() error { return os.WriteFile(marker, []byte("12\n"), 0o600) }},
	} {
		if err := c.put(); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenNode(home, log.NewNopLogger()); !errors.Is(err, ErrMarker) {
			t.Fatalf("%s named removed: %v", c.name, err)
		}
		kept(c.name)
		if err := os.RemoveAll(marker); err != nil {
			t.Fatal(err)
		}
	}
	n := &Node{home: home, keys: files}
	if err := n.MarkRemoved(42); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(marker); err != nil || string(b) != markerPrefix+"42\n" {
		t.Fatalf("marker %q %v", b, err)
	}
	if _, err := OpenNode(home, log.NewNopLogger()); !errors.Is(err, ErrRemoved) {
		t.Fatalf("a start with the marker: %v", err)
	}
	for _, f := range files {
		if _, err := os.Stat(f); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("a start with the marker left %s: %v", f, err)
		}
	}
	if _, err := os.Stat(state); err != nil {
		t.Fatalf("the signing state was removed: %v", err)
	}
	write()
	if err := n.EraseKeys(); err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if _, err := os.Stat(f); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("EraseKeys left %s: %v", f, err)
		}
	}
}

func TestRemovedAnchorRuleWaitsForBothSets(t *testing.T) {
	w := newNet(t, 7)
	pv := pvOf(t, "validator 3")
	v := validatorOf(&w.anchors[3])
	n := &Node{App: w.app, gone: make(chan uint64, 1)}
	g := &signGate{pv: pv}
	n.checkRemoved(g)
	if removed(n) {
		t.Fatal("an anchor that never signed stopped")
	}
	w.block()
	stranger := pvOf(t, "never a validator")
	n.checkRemoved(&signGate{pv: stranger})
	if removed(n) {
		t.Fatal("an anchor outside the set that never signed stopped")
	}
	pv.LastSignState.Height = w.app.height
	if res := w.block(w.anchorSet([]op.ValidatorKey{v}, nil, 1)); !res.TxResults[0].IsOK() {
		t.Fatalf("the removal: %s", res.TxResults[0].Log)
	}
	n.checkRemoved(g)
	if removed(n) {
		t.Fatal("stopped at the removing block while still a validator of the next one, without having voted for the removing block")
	}
	added := pvOf(t, "added validator")
	added.LastSignState.Height = 1
	var av op.ValidatorKey
	copy(av[:], added.Key.PubKey.Bytes())
	nf := key(t, "added freshness")
	w.block(w.anchorSet(nil, []op.Anchor{{Validator: av, Freshness: pub(&nf)}}, 2, &nf))
	m := &Node{App: w.app, gone: make(chan uint64, 1)}
	m.checkRemoved(&signGate{pv: added})
	if removed(m) {
		t.Fatal("an anchor added at the last block stopped")
	}
}

package anchor

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/op"
)

func TestRemovedAnchorRuleAfterARestartAtTheRemovingBlock(t *testing.T) {
	w := newNet(t, 7)
	w.blocks(1)
	pv := pvOf(t, "validator 3")
	v := validatorOf(&w.anchors[3])
	pv.LastSignState.Height = w.app.height
	w.block(w.anchorSet([]op.ValidatorKey{v}, nil, 2))
	h := w.app.height
	if hs := w.heights(); len(hs) == 0 || hs[len(hs)-1] != h {
		t.Fatalf("no snapshot at the removal %d: %v", h, hs)
	}
	again := newApp(t, w.dir, fold.Ed25519P256{})
	n := &Node{App: again, gone: make(chan uint64, 1)}
	n.checkRemoved(&signGate{pv: pv})
	if removed(n) {
		t.Fatal("stopped after a restart from the snapshot of the removing block while still a validator of the next one")
	}
}

func TestRemovedAnchorStopsAtStartWithoutNewBlocks(t *testing.T) {
	c := newCluster(t, 4, 0, 0)
	c.waitHeight(0, 2)
	home := c.tn.Home(3)
	keep := t.TempDir()
	files := []string{filepath.Join("config", "priv_validator_key.json"), filepath.Join("config", "node_key.json"), FreshnessFile}
	for _, f := range files {
		b, err := os.ReadFile(filepath.Join(home, f))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(keep, filepath.Base(f)), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c.submit(0, c.w.anchorSet([]op.ValidatorKey{c.validator(3)}, nil, 1))
	select {
	case err := <-waitExit(c.procs[3]):
		c.procs[3] = nil
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(60 * time.Second):
		t.Fatal("the removed anchor still runs")
	}
	for i := range 3 {
		c.kill(i)
		c.procs[i] = nil
	}
	for _, f := range files {
		b, err := os.ReadFile(filepath.Join(keep, filepath.Base(f)))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(home, f), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Remove(filepath.Join(home, RemovedFile)); err != nil {
		t.Fatal(err)
	}
	c.start(3)
	select {
	case err := <-waitExit(c.procs[3]):
		c.procs[3] = nil
		if err != nil {
			t.Fatalf("exit %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("with no new block the start check did not stop the removed anchor")
	}
	if _, err := os.Stat(filepath.Join(home, "config", "priv_validator_key.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the key is back: %v", err)
	}
}

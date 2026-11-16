package anchor

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/crn4/writ/op"
)

func TestRemovedAnchorErasesItsKeysAndExits(t *testing.T) {
	c := newCluster(t, 4, 0, 0)
	c.waitHeight(0, 2)
	h := c.submit(0, c.w.anchorSet([]op.ValidatorKey{c.validator(3)}, nil, 1))
	old := c.procs[3]
	exited := make(chan error, 1)
	go func() { exited <- old.Wait() }()
	select {
	case err := <-exited:
		if err != nil {
			t.Fatalf("the removed anchor exited with %v", err)
		}
	case <-time.After(90 * time.Second):
		t.Fatal("the removed anchor still runs")
	}
	c.procs[3] = nil
	home := c.tn.Home(3)
	for _, f := range []string{filepath.Join(home, "config", "priv_validator_key.json"), filepath.Join(home, "config", "node_key.json"), filepath.Join(home, FreshnessFile)} {
		if _, err := os.Stat(f); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s left: %v", f, err)
		}
	}
	if _, err := os.Stat(filepath.Join(home, RemovedFile)); err != nil {
		t.Fatalf("no removal marker: %v", err)
	}
	k := key(t, "after removal")
	h2 := c.submit(0, c.w.grant(&k, 2))
	if h2 <= h {
		t.Fatalf("no block after the removal: %d", h2)
	}
	for i := range 3 {
		c.waitHeight(i, h2+1)
	}
	c.sameHashes(h2+1, 0, 1, 2)
	c.start(3)
	select {
	case err := <-waitExit(c.procs[3]):
		if err != nil {
			t.Fatalf("a restart of the removed anchor: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the removed anchor started again")
	}
	c.procs[3] = nil
}

func waitExit(p interface{ Wait() error }) <-chan error {
	ch := make(chan error, 1)
	go func() { ch <- p.Wait() }()
	return ch
}

func TestRemovedAnchorLeavesASmallSetRunning(t *testing.T) {
	bin := buildRules1(t)
	for _, run := range []struct{ n, times int }{{2, 3}, {3, 2}} {
		for r := range run.times {
			t.Run(fmt.Sprintf("%d anchors, run %d", run.n, r), func(t *testing.T) {
				n := run.n
				c := newCluster(t, n, 0, 0)
				c.waitHeight(0, 2)
				c.bin = bin
				for i := range n {
					c.kill(i)
					c.start(i)
				}
				c.waitHeight(0, c.height(0)+1)
				T := uint64(time.Now().Unix()) + 12
				h := c.submit(0, c.w.upgrade(1, T, 1))
				for i := range n {
					c.waitHeight(i, h+1)
				}
				for time.Now().Unix() <= int64(T)+1 {
					time.Sleep(200 * time.Millisecond)
				}
				gone := n - 1
				hr := c.submit(0, c.w.anchorSet([]op.ValidatorKey{c.validator(gone)}, nil, 2))
				select {
				case err := <-waitExit(c.procs[gone]):
					c.procs[gone] = nil
					if err != nil {
						t.Fatalf("the removed anchor exited with %v", err)
					}
				case <-time.After(60 * time.Second):
					t.Fatal("the removed anchor still runs")
				}
				k := key(t, "after the removal")
				h2 := c.submit(0, c.w.grant(&k, 3))
				if h2 < hr+2 {
					t.Fatalf("the remaining anchors did not pass two blocks after the removal at %d: %d", hr, h2)
				}
			})
		}
	}
}

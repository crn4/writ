package anchor

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	dbm "github.com/cometbft/cometbft-db"
	cmtcfg "github.com/cometbft/cometbft/config"
	"github.com/cometbft/cometbft/store"
	"github.com/cometbft/cometbft/types"

	"github.com/crn4/writ/internal/tmpbin"
)

func TestRetainOnANetwork(t *testing.T) {
	c := newCluster(t, 1, 0, 1)
	c.waitHeight(0, 3)
	dir, err := tmpbin.Dir()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	short := filepath.Join(dir, "writ-anchor")
	build := exec.Command("go", "build", "-tags", "retainshort", "-o", short, "github.com/crn4/writ/cmd/writ-anchor")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	first := c.height(0)
	c.kill(0)
	nc, err := LoadNodeConfig(c.tn.Home(0))
	if err != nil {
		t.Fatal(err)
	}
	nc.App.Retain, nc.App.RetainSeconds, nc.App.SnapshotSeconds, nc.App.SnapshotOps, nc.App.RetainBytes = true, 4, 1, 1, 1<<30
	if err := SaveNodeConfig(c.tn.Home(0), &nc); err != nil {
		t.Fatal(err)
	}
	c.bin = short
	c.start(0)
	c.waitHeight(0, first)
	deadline := time.Now().Add(90 * time.Second)
	n := 0
	base := int64(1)
	for base <= 1 {
		if time.Now().After(deadline) {
			t.Fatalf("the blocks below the oldest kept snapshot are not deleted: base %d", base)
		}
		k := key(t, fmt.Sprintf("member %d", n))
		c.submit(0, c.w.grant(&k, uint64(n+1)))
		n++
		time.Sleep(time.Second)
		_, base = c.status(0)
	}
	if _, err := c.client(0).Block(context.Background(), ptr(base-1)); err == nil {
		t.Fatalf("block %d below the base %d is still served", base-1, base)
	}
	top := c.height(0)
	c.kill(0)
	cfg := cmtcfg.DefaultConfig()
	cfg.SetRoot(c.tn.Home(0))
	db, err := dbm.NewDB("blockstore", dbm.BackendType(cfg.DBBackend), cfg.DBDir())
	if err != nil {
		t.Fatal(err)
	}
	bs := store.NewBlockStore(db)
	meta, commit := bs.LoadBlockMeta(1), bs.LoadBlockCommit(1)
	if err := bs.Close(); err != nil {
		t.Fatal(err)
	}
	if meta != nil || commit != nil {
		t.Fatalf("block 1 below the base %d keeps its header %t or commit %t", base, meta != nil, commit != nil)
	}
	c.start(0)
	c.waitHeight(0, top)
	k := key(t, "after the restart")
	c.submit(0, c.w.grant(&k, uint64(n+1)))
	if h, b := c.status(0); h <= top || b < base {
		t.Fatalf("after the restart: height %d base %d, before %d %d", h, b, top, base)
	}
	if log, err := os.ReadFile(filepath.Join(c.tn.Home(0), "anchor.log")); err != nil || !strings.Contains(string(log), "blocks and snapshots kept") {
		t.Fatalf("the anchor does not report the bytes it keeps: %v", err)
	}
}

func ptr[T any](v T) *T { return &v }

func TestAnchorRefusesOtherCometParams(t *testing.T) {
	c := newCluster(t, 1, 0, 0)
	c.waitHeight(0, 2)
	c.kill(0)
	cfg := cmtcfg.DefaultConfig()
	cfg.SetRoot(c.tn.Home(0))
	doc, err := types.GenesisDocFromFile(cfg.GenesisFile())
	if err != nil {
		t.Fatal(err)
	}
	doc.ConsensusParams.Evidence.MaxBytes = 1 << 20
	if err := doc.SaveAs(cfg.GenesisFile()); err != nil {
		t.Fatal(err)
	}
	c.start(0)
	exited := make(chan error, 1)
	go func() { exited <- c.procs[0].Wait() }()
	select {
	case err := <-exited:
		if err == nil {
			t.Fatal("the anchor started with other consensus parameters")
		}
	case <-time.After(20 * time.Second):
		c.procs[0].Process.Kill()
		<-exited
		c.procs[0] = nil
		t.Fatal("the anchor runs with other consensus parameters")
	}
	c.procs[0] = nil
	b, err := os.ReadFile(filepath.Join(c.tn.Home(0), "anchor.log"))
	if err != nil || !strings.Contains(string(b), "not this release's") {
		t.Fatalf("the log does not say why: %v\n%s", err, b)
	}
}

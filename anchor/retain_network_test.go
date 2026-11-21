package anchor

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestRetainOnANetwork(t *testing.T) {
	c := newCluster(t, 1, 0, 1)
	c.waitHeight(0, 3)
	short := filepath.Join(t.TempDir(), "writ-anchor")
	build := exec.Command("go", "build", "-tags", "retainshort", "-o", short, "./cmd/writ-anchor")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	first := c.height(0)
	c.kill(0)
	nc, err := LoadNodeConfig(c.tn.Home(0))
	if err != nil {
		t.Fatal(err)
	}
	nc.App.Retain, nc.App.RetainSeconds, nc.App.SnapshotSeconds, nc.App.SnapshotOps = true, 4, 1, 1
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
	c.start(0)
	c.waitHeight(0, top)
	k := key(t, "after the restart")
	c.submit(0, c.w.grant(&k, uint64(n+1)))
	if h, b := c.status(0); h <= top || b < base {
		t.Fatalf("after the restart: height %d base %d, before %d %d", h, b, top, base)
	}
}

func ptr[T any](v T) *T { return &v }

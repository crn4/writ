package anchor

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/internal/tmpbin"
)

func buildRules(t *testing.T, tag string) string {
	t.Helper()
	dir, err := tmpbin.Dir()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	bin := filepath.Join(dir, "writ-anchor-"+tag)
	build := exec.Command("go", "build", "-tags", tag, "-o", bin, "github.com/crn4/writ/cmd/writ-anchor")
	build.Stdout, build.Stderr = os.Stderr, os.Stderr
	if err := build.Run(); err != nil {
		t.Fatal(err)
	}
	return bin
}

func TestUpgradeStopsAnOldAnchorAndItCatchesUpAfterUpdate(t *testing.T) {
	c := newCluster(t, 4, 0, 0)
	c.waitHeight(0, 2)
	for v := uint64(1); v <= fold.Rules; v++ {
		T := uint64(time.Now().Unix()) + 12
		c.submit(0, c.w.upgrade(v, T, v))
		for time.Now().Unix() <= int64(T)+1 {
			time.Sleep(200 * time.Millisecond)
		}
		h := c.height(0) + 2
		for i := range 4 {
			c.waitHeight(i, h)
		}
		c.sameHashes(h, 0, 1, 2, 3)
	}
	c.bin = buildRules(t, "testrulesnext")
	for i := range 3 {
		c.kill(i)
		c.start(i)
	}
	c.waitHeight(0, c.height(3)+1)
	T := uint64(time.Now().Unix()) + 20
	h := c.submit(0, c.w.upgrade(fold.Rules+1, T, fold.Rules+1))
	for i := range 4 {
		c.waitHeight(i, h+1)
	}
	old := c.procs[3]
	exited := make(chan error, 1)
	go func() { exited <- old.Wait() }()
	select {
	case <-exited:
	case <-time.After(time.Until(time.Unix(int64(T), 0)) + 60*time.Second):
		log, _ := os.ReadFile(filepath.Join(c.tn.Home(3), "anchor.log"))
		t.Fatalf("the anchor without rules %d still runs after T, heights %d %d:\n%s", fold.Rules+1, c.height(0), c.height(3), tail(string(log), 40))
	}
	c.procs[3] = nil
	log, _ := os.ReadFile(filepath.Join(c.tn.Home(3), "anchor.log"))
	if !strings.Contains(string(log), fmt.Sprintf("rules %d from", fold.Rules+1)) {
		t.Fatalf("the old anchor stopped without naming the rules:\n%s", tail(string(log), 30))
	}
	stopped := c.height(0)
	k := key(t, "after T")
	h2 := c.submit(0, c.w.grant(&k, fold.Rules+2))
	if h2 <= stopped {
		t.Fatalf("no block after T on the updated anchors: %d", h2)
	}
	c.start(3)
	for i := range 4 {
		c.waitHeight(i, h2+1)
	}
	c.sameHashes(h2+1, 0, 1, 2, 3)
}

func tail(s string, n int) string {
	lines := strings.Split(s, "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

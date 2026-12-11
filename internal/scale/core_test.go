//go:build scale

package scale

import (
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/crn4/writ/access"
	"github.com/crn4/writ/internal/opgen"
	"github.com/crn4/writ/nodes"
)

func heap() int64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return int64(m.HeapAlloc)
}

func mib(b int64) float64 { return float64(b) / (1 << 20) }

func timed(n int, f func()) time.Duration {
	start := time.Now()
	for range n {
		f()
	}
	return time.Since(start) / time.Duration(n)
}

func TestCoreAtScale(t *testing.T) {
	sizes := []int{1000, 10_000, 100_000}
	if v := os.Getenv("SCALE_CORE_NODES"); v != "" {
		sizes = nil
		for _, f := range strings.Split(v, ",") {
			n, err := strconv.Atoi(f)
			if err != nil || n < 1 {
				t.Fatalf("SCALE_CORE_NODES: %q", f)
			}
			sizes = append(sizes, n)
		}
	}
	for _, n := range sizes {
		base := heap()
		start := time.Now()
		txBytes := 0
		st, err := opgen.Load(opgen.LoadConfig{Seed: 7, Mode: opgen.Growth, Nodes: n, Ops: 2 * n, P256: 10}, func(b *opgen.Block) error {
			for _, tx := range b.Txs {
				txBytes += len(tx)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		loadTook := time.Since(start)
		stats := *st
		s, end := stats.State, stats.End
		stats.State, st = nil, nil
		stateHeap := heap() - base
		builder := access.NewBuilder()
		tb := builder.Build(s, end)
		build := timed(5, func() { tb = builder.Build(s, end) })
		tableHeap := heap() - base - stateHeap
		dir := nodes.Build(s, tb, nil)
		nodesHeap := heap() - base - stateHeap - tableHeap
		first := timed(3, func() { nodes.Build(s, tb, nil) })
		again := timed(5, func() { nodes.Build(s, tb, dir) })
		t.Logf("%7d nodes: %d ops (%d live nodes, %d records, %d B of txs) loaded in %v; heap: state %.2f MiB, access table with its builder %.2f MiB, directory %.2f MiB; access build %v, directory build %v, rebuild %v",
			n, stats.Ops, stats.LiveNodes, stats.Records, txBytes, loadTook.Round(time.Millisecond), mib(stateHeap), mib(tableHeap), mib(nodesHeap),
			build.Round(time.Microsecond), first.Round(time.Microsecond), again.Round(time.Microsecond))
		t.Logf("facts by kind (node, tag, allow, route, _, pool) %v, ops by kind %v", stats.Facts, stats.Kinds)
		runtime.KeepAlive(s)
		runtime.KeepAlive(builder)
		runtime.KeepAlive(dir)
		runtime.KeepAlive(tb)
	}
}

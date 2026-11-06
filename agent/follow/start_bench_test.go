package follow

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cometbft/cometbft/types"

	"github.com/crn4/writ/anchor/cmtblock"
	"github.com/crn4/writ/block"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/ledger"
)

const (
	blockTime  = 300 * time.Millisecond
	rtt        = 50 * time.Millisecond
	pageBlocks = 512
)

type delayed struct {
	c     *testChain
	src   Source
	rtt   time.Duration
	light int
	pages int
}

func (d *delayed) Latest(ctx context.Context, now time.Time) (*types.LightBlock, error) {
	time.Sleep(time.Duration(d.light) * d.rtt)
	return d.c.Latest(ctx, now)
}

func (d *delayed) Blocks(ctx context.Context, from, to int64) (Page, error) {
	d.pages++
	time.Sleep(d.rtt)
	return d.src.Blocks(ctx, from, to)
}

func startChain(b *testing.B, empty, ops int) (*testChain, int64) {
	c := newTestChain(b, 4)
	every := (empty + ops) / (ops + 1)
	var opHeights []int64
	for i := 1; i <= empty+ops; i++ {
		if i%every == 0 && len(opHeights) < ops {
			c.nextIn(blockTime, c.grant())
			opHeights = append(opHeights, c.top)
			continue
		}
		c.nextIn(blockTime)
	}
	return c, opHeights[ops-11]
}

func copyLedger(b *testing.B, from string) string {
	to := b.TempDir()
	entries, err := os.ReadDir(from)
	if err != nil {
		b.Fatal(err)
	}
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(from, e.Name()))
		if err != nil {
			b.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(to, e.Name()), data, 0o600); err != nil {
			b.Fatal(err)
		}
	}
	return to
}

func BenchmarkStart(b *testing.B) {
	for _, empty := range []int{10_000, 100_000} {
		c, tenBehind := startChain(b, empty, 1000)
		top := c.top
		warmAt := map[string]int64{"quiet": top - 1, "changed": tenBehind}
		warm := map[string]string{}
		for name, at := range warmAt {
			dir := b.TempDir()
			c.top = at
			l := c.ledgerIn(dir)
			if _, err := New(l, c, []Source{&source{c: c}}, c.now, trust).Until(ctx, at, time.Second, time.Millisecond); err != nil {
				b.Fatal(err)
			}
			warm[name] = dir
		}
		c.top = top
		for _, lat := range []time.Duration{0, rtt} {
			for _, start := range []string{"cold", "quiet", "changed"} {
				b.Run(fmt.Sprintf("empty=%d/ops=1000/%s/rtt=%v", empty, start, lat), func(b *testing.B) {
					var d *delayed
					for range b.N {
						b.StopTimer()
						dir := b.TempDir()
						if start == "cold" {
							if err := ledger.Init(dir, &c.g); err != nil {
								b.Fatal(err)
							}
						} else {
							dir = copyLedger(b, warm[start])
						}
						d = &delayed{c: c, src: &source{c: c, max: pageBlocks}, rtt: lat, light: 6}
						if start == "cold" {
							d.light = 10
						}
						b.StartTimer()
						l, err := ledger.Open(dir, fold.Ed25519P256{})
						if err != nil {
							b.Fatal(err)
						}
						if _, err := New(l, d, []Source{d}, c.now, trust).Until(ctx, top, time.Second, time.Millisecond); err != nil {
							b.Fatal(err)
						}
						b.StopTimer()
						if l.Height() != uint64(top) {
							b.Fatalf("at %d of %d", l.Height(), top)
						}
						b.StartTimer()
					}
					b.ReportMetric(float64(d.pages), "pages")
				})
			}
		}
	}
}

func BenchmarkVerifyCommit(b *testing.B) {
	c := newTestChain(b, 4)
	c.next(c.grant())
	vals, _, ok := validatorSet(c.after[0])
	if !ok {
		b.Fatal("no set")
	}
	h := c.head(1)
	cm, err := cmtblock.Commit(c.commits[1])
	if err != nil {
		b.Fatal(err)
	}
	chain := []byte(chainID)
	b.ReportAllocs()
	for range b.N {
		if _, err := block.VerifySigned(chain, h, &cm, vals); err != nil {
			b.Fatal(err)
		}
	}
}

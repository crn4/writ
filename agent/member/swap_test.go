package member

import (
	"context"
	"testing"
	"time"

	"github.com/crn4/writ/endpoint"
)

func TestWorkerAnchorsSwap(t *testing.T) {
	f := newFixture(t, 1)
	answer := func(*endpoint.MemberQuery) []byte { return endpoint.AppendAnswer(nil, nil) }
	old, added := &fakeAnchor{answer: answer}, &fakeAnchor{answer: answer}
	clk := &clocks{now: time.Unix(1_700_000_000, 0)}
	wk, _ := f.worker(old, clk, &woken{sets: map[[32]byte]string{}})
	snap := Snapshot{Height: 5, Hash: [32]byte{5}, Targets: []Target{f.nodes[0].target()}}
	wk.query(context.Background(), &snap, clk.Now())
	wk.SetAnchors(nil)
	wk.query(context.Background(), &snap, clk.Now())
	wk.SetAnchors([]Anchor{added})
	wk.query(context.Background(), &snap, clk.Now())
	if old.queries != 2 || added.queries != 1 {
		t.Fatalf("queries: %d to the old anchor, %d to the added one", old.queries, added.queries)
	}
}

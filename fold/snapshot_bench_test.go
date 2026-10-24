package fold

import (
	"testing"

	"github.com/crn4/writ/snapshot"
)

const benchChunkLog = 6

func BenchmarkSnapshotMeta256(b *testing.B) {
	n, _ := accessNetwork(b, 256)
	var tk snapshot.Taker
	tk.Meta(n.s, benchChunkLog)
	b.ReportAllocs()
	for b.Loop() {
		tk.Meta(n.s, benchChunkLog)
	}
}

func BenchmarkSnapshotRestore256(b *testing.B) {
	n, _ := accessNetwork(b, 256)
	m, chunks := takeSnapshot(b, n.s, benchChunkLog)
	app := n.s.Commit()
	b.ReportAllocs()
	for b.Loop() {
		r, err := snapshot.NewRestorer(m, app)
		if err != nil {
			b.Fatal(err)
		}
		for i, c := range chunks {
			if err := r.Apply(i, c); err != nil {
				b.Fatal(err)
			}
		}
		if _, err := r.Finish(); err != nil {
			b.Fatal(err)
		}
	}
}

package snapshot

import (
	"fmt"
	"os"
	"testing"
	"time"
	"unsafe"

	"github.com/crn4/writ/internal/opgen"
)

const benchOps = 10_000

func pagesBytes(pages [][]byte) int64 {
	n := 0
	for _, p := range pages {
		n += len(p)
	}
	return int64(n)
}

func BenchmarkPageEncode(b *testing.B) {
	p := DefaultParams()
	f := loadFixture(b, benchOps)
	b.SetBytes(pagesBytes(f.pages(b, &p)))
	b.ReportAllocs()
	w := NewPageWriter(&p, f.head.Bounds())
	for b.Loop() {
		w.Reset(&p, f.head.Bounds())
		for _, e := range f.entries {
			if err := w.Add(e); err != nil {
				b.Fatal(err)
			}
		}
		_ = w.Pages()
	}
	b.ReportMetric(float64(len(f.entries)), "ops")
}

func BenchmarkPageDecode(b *testing.B) {
	p := DefaultParams()
	f := loadFixture(b, benchOps)
	pages := f.pages(b, &p)
	b.SetBytes(pagesBytes(pages))
	b.ReportAllocs()
	var r PageReader
	for b.Loop() {
		r.Reset(&p, f.head.Bounds())
		for _, page := range pages {
			if err := r.Open(page); err != nil {
				b.Fatal(err)
			}
			for _, ok := r.Next(); ok; _, ok = r.Next() {
			}
		}
		if r.Err() != nil || r.Count() != uint64(len(f.entries)) {
			b.Fatal(r.Err())
		}
	}
	b.ReportMetric(float64(len(f.entries)), "ops")
}

func BenchmarkFileV2Encode(b *testing.B) {
	p := DefaultParams()
	file := loadFixture(b, benchOps).file(b, &p)
	buf := file.Append(nil)
	b.SetBytes(int64(len(buf)))
	b.ReportAllocs()
	for b.Loop() {
		buf = file.Append(buf[:0])
	}
}

func BenchmarkFileV2Decode(b *testing.B) {
	p := DefaultParams()
	file := loadFixture(b, benchOps).file(b, &p)
	buf := file.Append(nil)
	b.SetBytes(int64(len(buf)))
	b.ReportAllocs()
	for b.Loop() {
		if _, err := DecodeFileV2(buf, &p); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportMetric(float64(len(file.Parts)), "parts")
}

func BenchmarkManifestDecode(b *testing.B) {
	p := DefaultParams()
	file := loadFixture(b, benchOps).file(b, &p)
	buf := file.Manifest.Append(nil)
	b.SetBytes(int64(len(buf)))
	b.ReportAllocs()
	for b.Loop() {
		if _, err := DecodeManifest(buf, &p); err != nil {
			b.Fatal(err)
		}
	}
}

func (ix *Index) footprint() int {
	n := cap(ix.ops)*int(unsafe.Sizeof(Carried{})) + cap(ix.refs)*4 + cap(ix.introAt)*4 + cap(ix.counters)*8 +
		cap(ix.revokes)*int(unsafe.Sizeof(revokeID{}))
	for _, t := range []*table{&ix.eras, &ix.facts, &ix.subjects} {
		n += cap(t.start)*4 + cap(t.pos)*4 + cap(t.events)*int(unsafe.Sizeof(Event{})) + cap(t.raw)*int(unsafe.Sizeof(rawEvent{}))
	}
	return n
}

func BenchmarkPassA(b *testing.B) {
	for _, g := range []struct {
		name string
		mode opgen.Mode
	}{{"growth/5000x100k", opgen.Growth}, {"churn/5000x100k", opgen.Churn}} {
		b.Run(g.name, func(b *testing.B) {
			p := DefaultParams()
			ls := loadInput(b, g.mode, 5000, 100_000)
			f, err := ls.in.file(b, ls.st, &p)
			if err != nil {
				b.Fatal(err)
			}
			var ix Index
			if err := ix.Build(ls.st, &f, &p); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				if err := ix.Build(ls.st, &f, &p); err != nil {
					b.Fatal(err)
				}
			}
			ops := float64(ix.Len())
			b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N)/ops, "ns/carried")
			b.ReportMetric(float64(ix.footprint())/ops, "B/carried")
			b.ReportMetric(ops, "carried")
		})
	}
}

func BenchmarkBuild(b *testing.B) {
	type grid struct {
		name  string
		mode  opgen.Mode
		nodes int
		ops   int
		heavy bool
	}
	for _, g := range []grid{
		{"growth/5000x100k", opgen.Growth, 5000, 100_000, false},
		{"churn/5000x100k", opgen.Churn, 5000, 100_000, false},
		{"growth/50000x200k", opgen.Growth, 50_000, 200_000, true},
		{"churn/50000x1m", opgen.Churn, 50_000, 1_000_000, true},
	} {
		b.Run(g.name, func(b *testing.B) {
			if g.heavy && os.Getenv("WRIT_BENCH_HEAVY") != "1" {
				b.Skip("a 50000-node grid runs with WRIT_BENCH_HEAVY=1")
			}
			p := DefaultParams()
			in := loadBuildInput(b, g.mode, g.nodes, g.ops)
			var bl Builder
			f, err := bl.Build(in, &p)
			if err != nil {
				b.Fatal(err)
			}
			size := len(f.Append(nil))
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				if f, err = bl.Build(in, &p); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(int(f.Manifest.OpsCount)+len(f.Control.Ops)), "carried")
			b.ReportMetric(float64(g.ops), "ops")
			b.ReportMetric(float64(size), "snapshot-B")
		})
	}
}

func BenchmarkVerify(b *testing.B) {
	type grid struct {
		name  string
		mode  opgen.Mode
		nodes int
		ops   int
		heavy bool
	}
	for _, g := range []grid{
		{"growth/5000x100k", opgen.Growth, 5000, 100_000, false},
		{"churn/5000x100k", opgen.Churn, 5000, 100_000, false},
		{"growth/50000x200k", opgen.Growth, 50_000, 200_000, true},
		{"churn/50000x1m", opgen.Churn, 50_000, 1_000_000, true},
	} {
		for _, threads := range []int{1, 4} {
			b.Run(fmt.Sprintf("%s/%d", g.name, threads), func(b *testing.B) {
				if g.heavy && os.Getenv("WRIT_BENCH_HEAVY") != "1" {
					b.Skip("a 50000-node grid runs with WRIT_BENCH_HEAVY=1")
				}
				p := DefaultParams()
				p.VerifyThreads = threads
				s := honestSnap(b, loadBuildInput(b, g.mode, g.nodes, g.ops), &p)
				v, err := NewVerifier(&p)
				if err != nil {
					b.Fatal(err)
				}
				if _, err := v.Verify(s.b, &s.trust); err != nil {
					b.Fatal(err)
				}
				var sigTime, total time.Duration
				var rep Report
				b.SetBytes(int64(len(s.b)))
				b.ReportAllocs()
				b.ResetTimer()
				for b.Loop() {
					r, err := v.Verify(s.b, &s.trust)
					if err != nil {
						b.Fatal(err)
					}
					rep = r.Report
					sigTime += rep.SigTime
					total += rep.Time
				}
				n := float64(b.N)
				b.ReportMetric(sigTime.Seconds()*1000/n, "sig-ms")
				b.ReportMetric((total-sigTime).Seconds()*1000/n, "logic-ms")
				b.ReportMetric(float64(rep.PageSigs+rep.ControlSigs), "sigs")
				b.ReportMetric(float64(rep.Ops), "carried")
				b.ReportMetric(float64(rep.Records), "records")
			})
		}
	}
}

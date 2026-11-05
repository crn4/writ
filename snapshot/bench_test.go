package snapshot

import "testing"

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

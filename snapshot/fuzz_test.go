package snapshot

import (
	"bytes"
	"testing"

	"github.com/crn4/writ/codec"
)

func fuzzParams() Params {
	p := DefaultParams()
	p.PageBytes = 1 << 16
	p.MaxParts = 64
	p.MaxManifestBytes = 1 << 13
	p.MaxControlBytes = 1 << 16
	p.MaxControlOps = 16
	p.MaxRegenesis = 4
	p.MaxAnchors = 8
	p.MaxOps = 1 << 12
	return p
}

var fuzzBounds = Bounds{Height: 1000, Time: 1_800_010_000}

func FuzzManifest(f *testing.F) {
	p := fuzzParams()
	fx := loadFixture(f, 40)
	file := fx.file(f, &p)
	f.Add(file.Manifest.Append(nil))
	f.Add([]byte{0x8b, 0x02})
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := DecodeManifest(b, &p)
		if err != nil {
			return
		}
		if !bytes.Equal(m.Append(nil), b) {
			t.Fatal("accepted a manifest that does not re-encode to itself")
		}
		if len(m.PartHashes) > p.MaxParts || len(m.PartHashes) < 3 || m.OpsCount > uint64(p.MaxOps) || m.Height == 0 || m.Time == 0 || m.AnchorsPrev.Len() == 0 {
			t.Fatal("accepted a manifest out of bounds")
		}
	})
}

func FuzzControl(f *testing.F) {
	p := fuzzParams()
	fx := loadFixture(f, 40)
	c := fx.control
	c.Ops = []Entry{{3, 1_800_000_030, []byte{1}}, {3, 1_800_000_030, []byte{2}}, {7, 1_800_000_070, []byte{3}}}
	f.Add(c.Append(nil))
	c.Regenesis = nil
	f.Add(c.Append(nil))
	f.Fuzz(func(t *testing.T, b []byte) {
		c, err := DecodeControl(b, &p, fuzzBounds)
		if err != nil {
			return
		}
		if !bytes.Equal(c.Append(nil), b) {
			t.Fatal("accepted a control part that does not re-encode to itself")
		}
		if len(c.Ops) > p.MaxControlOps || len(c.Regenesis) > p.MaxRegenesis {
			t.Fatal("accepted a control part out of bounds")
		}
		seq := sequence{bounds: fuzzBounds}
		for _, e := range c.Ops {
			if !seq.next(e.Height, e.Time) || len(e.Tx) == 0 {
				t.Fatal("accepted an operation out of order")
			}
		}
		for i, r := range c.Regenesis {
			if r.Record.Number != uint64(i)+1 || r.Height != r.Record.Height || r.Height >= fuzzBounds.Height {
				t.Fatal("accepted a Regenesis record out of order")
			}
		}
	})
}

func FuzzPage(f *testing.F) {
	p := fuzzParams()
	f.Add(rawPage(Entry{3, 1_800_000_030, []byte{1}}, Entry{3, 1_800_000_030, []byte{2, 3}}, Entry{9, 1_800_000_090, []byte{4}}), uint8(1))
	f.Add(rawPage(Entry{1000, fuzzBounds.Time, []byte{1}}), uint8(2))
	fx := loadFixture(f, 40)
	for _, page := range fx.pages(f, &p) {
		f.Add(page, uint8(1))
	}
	f.Fuzz(func(t *testing.T, b []byte, split uint8) {
		bounds := fuzzBounds
		if split == 0 {
			bounds = Bounds{Height: 1 << 40, Time: 1 << 40}
		}
		var r PageReader
		r.Reset(&p, bounds)
		if r.Open(b) != nil {
			return
		}
		var got []Entry
		for e, ok := r.Next(); ok; e, ok = r.Next() {
			got = append(got, e)
		}
		if r.Err() != nil {
			return
		}
		if len(b) > p.PageBytes || len(got) == 0 || r.Count() != uint64(len(got)) {
			t.Fatal("accepted a page out of bounds")
		}
		if !bytes.Equal(rawPage(got...), b) {
			t.Fatal("accepted a page that does not re-encode to itself")
		}
		w := NewPageWriter(&p, bounds)
		for _, e := range got {
			if err := w.Add(e); err != nil {
				t.Fatalf("the writer refuses an accepted entry: %v", err)
			}
		}
		back, err := readPages(&p, bounds, w.Pages())
		if err != nil || len(back) != len(got) {
			t.Fatalf("rewritten pages: %v", err)
		}
		at := int(split) % len(got)
		var r2 PageReader
		r2.Reset(&p, bounds)
		if r2.Open(rawPage(got[:at+1]...)) != nil {
			t.Fatal("prefix refused")
		}
		for _, ok := r2.Next(); ok; _, ok = r2.Next() {
		}
		if at+1 < len(got) {
			if r2.Open(rawPage(got[at+1:]...)) != nil {
				t.Fatal("suffix refused")
			}
			for _, ok := r2.Next(); ok; _, ok = r2.Next() {
			}
		}
		if r2.Err() != nil || r2.Count() != uint64(len(got)) {
			t.Fatalf("split pages: %v", r2.Err())
		}
	})
}

func FuzzFileV2(f *testing.F) {
	p := fuzzParams()
	fx := loadFixture(f, 40)
	file := fx.file(f, &p)
	f.Add(file.Append(nil))
	f.Add(codec.AppendUint(codec.AppendArray(nil, 3), 2))
	f.Fuzz(func(t *testing.T, b []byte) {
		file, err := DecodeFileV2(b, &p)
		if err != nil {
			return
		}
		if !bytes.Equal(file.Append(nil), b) {
			t.Fatal("accepted a file that does not re-encode to itself")
		}
		for i := range file.Parts {
			if PartHash(file.Kind(i), i, file.Parts[i]) != file.Manifest.PartHashes[i] {
				t.Fatalf("part %d does not match its hash", i)
			}
		}
	})
}

func TestFuzzSeedsAccepted(t *testing.T) {
	p := fuzzParams()
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	fx := loadFixture(t, 40)
	file := fx.file(t, &p)
	if _, err := DecodeFileV2(file.Append(nil), &p); err != nil {
		t.Fatalf("file: %v", err)
	}
	if _, err := DecodeManifest(file.Manifest.Append(nil), &p); err != nil {
		t.Fatalf("manifest: %v", err)
	}
	if _, err := DecodeControl(fx.control.Append(nil), &p, fuzzBounds); err != nil {
		t.Fatalf("control: %v", err)
	}
	if _, err := readPages(&p, fuzzBounds, fx.pages(t, &p)); err != nil {
		t.Fatalf("pages: %v", err)
	}
}

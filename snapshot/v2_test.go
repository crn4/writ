package snapshot

import (
	"bytes"
	"runtime"
	"crypto/sha256"
	"errors"
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

func TestParamsValidate(t *testing.T) {
	def := DefaultParams()
	if err := def.Validate(); err != nil {
		t.Fatalf("defaults: %v", err)
	}
	small := smallParams()
	if err := small.Validate(); err != nil {
		t.Fatalf("small: %v", err)
	}
	for _, tc := range []struct {
		name string
		edit func(*Params)
	}{
		{"no threads", func(p *Params) { p.VerifyThreads = 0 }},
		{"too many threads", func(p *Params) { p.VerifyThreads = 65 }},
		{"no batch", func(p *Params) { p.BatchSize = 0 }},
		{"huge batch", func(p *Params) { p.BatchSize = 1<<16 + 1 }},
		{"small page", func(p *Params) { p.PageBytes = 1<<16 - 1 }},
		{"huge page", func(p *Params) { p.PageBytes = 1<<28 + 1 }},
		{"no ops", func(p *Params) { p.MaxOps = 0 }},
		{"huge ops", func(p *Params) { p.MaxOps = 1<<32 + 1 }},
		{"two parts", func(p *Params) { p.MaxParts = 2 }},
		{"huge parts", func(p *Params) { p.MaxParts = 1<<24 + 1 }},
		{"small manifest", func(p *Params) { p.MaxManifestBytes = 1<<12 - 1 }},
		{"manifest below parts", func(p *Params) { p.MaxParts = 1 << 20 }},
		{"huge manifest", func(p *Params) { p.MaxManifestBytes = 1<<28 + 1 }},
		{"small control", func(p *Params) { p.MaxControlBytes = 1<<12 - 1 }},
		{"huge control", func(p *Params) { p.MaxControlBytes = 1<<28 + 1 }},
		{"negative control ops", func(p *Params) { p.MaxControlOps = -1 }},
		{"negative regenesis", func(p *Params) { p.MaxRegenesis = -1 }},
		{"huge regenesis", func(p *Params) { p.MaxRegenesis = 1<<16 + 1 }},
		{"control ops over control bytes", func(p *Params) { p.MaxControlOps = 1 << 24 }},
		{"no anchors", func(p *Params) { p.MaxAnchors = 0 }},
		{"huge anchors", func(p *Params) { p.MaxAnchors = 1<<16 + 1 }},
		{"chunk log", func(p *Params) { p.ChunkLog = MaxChunkLog + 1 }},
		{"small chunk", func(p *Params) { p.ChunkBytes = 1<<10 - 1 }},
		{"huge chunk", func(p *Params) { p.ChunkBytes = maxChunkBytes + 1 }},
	} {
		p := DefaultParams()
		tc.edit(&p)
		if err := p.Validate(); !errors.Is(err, ErrParams) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

func testManifest(t *testing.T) Manifest {
	t.Helper()
	p := smallParams()
	return loadFixture(t, 400).file(t, &p).Manifest
}

func TestManifestRoundTrip(t *testing.T) {
	p := DefaultParams()
	m := testManifest(t)
	b := m.Append(nil)
	back, err := DecodeManifest(b, &p)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back.Append(nil), b) || back.Hash() != m.Hash() || back.Hash() != ManifestHash(b) {
		t.Fatal("manifest does not round-trip")
	}
	if ManifestHash(b) == sha256.Sum256(b) {
		t.Fatal("manifest hash has no domain")
	}
	if back.Height != m.Height || back.Time != m.Time || back.OpsCount != m.OpsCount || back.Counts != m.Counts ||
		back.AppHash != m.AppHash || back.MetaHash != m.MetaHash || !slices.Equal(back.PartHashes, m.PartHashes) ||
		string(back.ChainID) != string(m.ChainID) || back.Regenesis != m.Regenesis || !bytes.Equal(back.AnchorsPrev.Bytes(), m.AnchorsPrev.Bytes()) {
		t.Fatal("manifest fields differ")
	}
}

func TestManifestMalformed(t *testing.T) {
	p := DefaultParams()
	base := testManifest(t)
	unsorted := codec.AppendArray(nil, 2)
	a := base.AnchorsPrev.Cursor()
	a.Next()
	first := a.Anchor().Append(nil)
	a.Next()
	unsorted = append(append(unsorted, a.Anchor().Append(nil)...), first...)
	for _, tc := range []struct {
		name string
		edit func(*Manifest)
		raw  func([]byte) []byte
		want error
	}{
		{"fields", nil, func(b []byte) []byte { b[0]--; return b }, ErrManifest},
		{"version 1", nil, func(b []byte) []byte { b[1] = 1; return b }, ErrVersion},
		{"version 3", nil, func(b []byte) []byte { b[1] = 3; return b }, ErrVersion},
		{"version 3 with other fields", nil, func(b []byte) []byte { b[0], b[1] = b[0]+1, 3; return append(b, 0) }, ErrVersion},
		{"no chain id", func(m *Manifest) { m.ChainID = nil }, nil, ErrManifest},
		{"long chain id", func(m *Manifest) { m.ChainID = bytes.Repeat([]byte{'a'}, op.MaxChainID+1) }, nil, ErrManifest},
		{"height 0", func(m *Manifest) { m.Height = 0 }, nil, ErrManifest},
		{"huge height", func(m *Manifest) { m.Height = maxHeight + 1 }, nil, ErrManifest},
		{"time 0", func(m *Manifest) { m.Time = 0 }, nil, ErrManifest},
		{"no anchors", func(m *Manifest) { m.AnchorsPrev = op.Anchors{} }, nil, ErrManifest},
		{"unsorted anchors", nil, func(b []byte) []byte {
			at := bytes.Index(b, base.AnchorsPrev.Bytes())
			return slices.Concat(b[:at], unsorted, b[at+len(base.AnchorsPrev.Bytes()):])
		}, ErrManifest},
		{"two parts", func(m *Manifest) { m.PartHashes = m.PartHashes[:2] }, nil, ErrManifest},
		{"too many parts", func(m *Manifest) { m.PartHashes = make([][sha256.Size]byte, p.MaxParts+1) }, nil, ErrLimit},
		{"too many ops", func(m *Manifest) { m.OpsCount = uint64(p.MaxOps) + 1 }, nil, ErrLimit},
		{"control count", func(m *Manifest) { m.Counts[state.SectionControl] = 2 }, nil, ErrManifest},
		{"short app hash", nil, func(b []byte) []byte {
			at := bytes.Index(b, base.AppHash[:])
			return slices.Concat(b[:at-2], []byte{0x58, 31}, b[at:at+31], b[at+32:])
		}, ErrManifest},
		{"non-canonical regenesis", nil, func(b []byte) []byte {
			at := 2 + 1 + len(base.ChainID)
			return slices.Concat(b[:at], []byte{0x18, b[at]}, b[at+1:])
		}, ErrManifest},
		{"trailing", nil, func(b []byte) []byte { return append(b, 0) }, ErrManifest},
	} {
		m := base
		m.PartHashes = slices.Clone(base.PartHashes)
		if tc.edit != nil {
			tc.edit(&m)
		}
		b := m.Append(nil)
		if tc.raw != nil {
			b = tc.raw(b)
		}
		if _, err := DecodeManifest(b, &p); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
	few := p
	few.MaxAnchors = 2
	if _, err := DecodeManifest(base.Append(nil), &few); !errors.Is(err, ErrManifest) {
		t.Errorf("anchors over the limit: %v", err)
	}
	tight := p
	b := base.Append(nil)
	tight.MaxManifestBytes = len(b) - 1
	if _, err := DecodeManifest(b, &tight); !errors.Is(err, ErrLimit) {
		t.Errorf("manifest bytes: %v", err)
	}
	for n := range len(b) {
		if _, err := DecodeManifest(b[:n], &p); err == nil {
			t.Fatalf("truncated to %d bytes: accepted", n)
		}
	}
}

func TestControlRoundTrip(t *testing.T) {
	p := DefaultParams()
	f := loadFixture(t, 400)
	b := f.control.Append(nil)
	c, err := DecodeControl(b, &p, f.head.Bounds())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(c.Append(nil), b) || len(c.Regenesis) != 1 || len(c.Ops) != len(f.control.Ops) ||
		c.Regenesis[0].Record.Height != 1 || string(c.Regenesis[0].Record.ChainID) != fixtureChainID {
		t.Fatal("control does not round-trip")
	}
	empty := Control{GenesisHash: f.control.GenesisHash, Genesis: f.control.Genesis}
	if c, err := DecodeControl(empty.Append(nil), &p, f.head.Bounds()); err != nil || len(c.Ops) != 0 || len(c.Regenesis) != 0 {
		t.Fatalf("empty control: %v", err)
	}
}

func TestControlMalformed(t *testing.T) {
	p := DefaultParams()
	f := loadFixture(t, 400)
	bounds := f.head.Bounds()
	op0 := f.control.Ops[0]
	for _, tc := range []struct {
		name   string
		edit   func(*Control)
		raw    func([]byte) []byte
		params func(*Params)
		want   error
	}{
		{"fields", nil, func(b []byte) []byte { b[0]--; return b }, nil, ErrControl},
		{"genesis hash", func(c *Control) { c.GenesisHash[0] ^= 1 }, nil, nil, ErrGenesis},
		{"genesis bytes", func(c *Control) { c.Genesis = append(slices.Clone(c.Genesis), ' ') }, nil, nil, ErrGenesis},
		{"no genesis", func(c *Control) { c.Genesis = nil; c.GenesisHash = sha256.Sum256(nil) }, nil, nil, ErrControl},
		{"regenesis height differs", func(c *Control) { c.Regenesis[0].Height = 2 }, nil, nil, ErrSequence},
		{"regenesis height 0", func(c *Control) {
			c.Regenesis[0].Height, c.Regenesis[0].Record = 0, testRecord(t, 1, 0, fixtureChainID)
		}, nil, nil, ErrSequence},
		{"regenesis at H", func(c *Control) {
			c.Regenesis[0].Height, c.Regenesis[0].Record = bounds.Height, testRecord(t, 1, bounds.Height, fixtureChainID)
		}, nil, nil, ErrSequence},
		{"regenesis number", func(c *Control) { c.Regenesis[0].Record = testRecord(t, 2, 1, fixtureChainID) }, nil, nil, ErrSequence},
		{"regenesis order", func(c *Control) {
			c.Regenesis = []RegenEntry{{Height: 2, Record: testRecord(t, 1, 2, "a")}, {Height: 2, Record: testRecord(t, 2, 2, "b")}}
		}, nil, nil, ErrSequence},
		{"regenesis record", nil, func(b []byte) []byte {
			at := bytes.Index(b, f.control.Regenesis[0].Record.Append(nil))
			b[at+1] = 0xff
			return b
		}, nil, ErrControl},
		{"too many regenesis", nil, nil, func(p *Params) { p.MaxRegenesis = 0 }, ErrLimit},
		{"too many ops", nil, nil, func(p *Params) { p.MaxControlOps = len(f.control.Ops) - 1 }, ErrLimit},
		{"control bytes", nil, nil, func(p *Params) { p.MaxControlBytes = len(f.control.Append(nil)) - 1 }, ErrLimit},
		{"op height 0", func(c *Control) { c.Ops[0].Height = 0 }, nil, nil, ErrSequence},
		{"op time 0", func(c *Control) { c.Ops[0].Time = 0 }, nil, nil, ErrSequence},
		{"op beyond H", func(c *Control) { c.Ops = append(c.Ops, Entry{bounds.Height + 1, bounds.Time, op0.Tx}) }, nil, nil, ErrSequence},
		{"op after time H", func(c *Control) { c.Ops = append(c.Ops, Entry{bounds.Height - 1, bounds.Time + 1, op0.Tx}) }, nil, nil, ErrSequence},
		{"op at H off time", func(c *Control) { c.Ops = append(c.Ops, Entry{bounds.Height, bounds.Time - 1, op0.Tx}) }, nil, nil, ErrSequence},
		{"op height down", func(c *Control) { c.Ops = append(c.Ops, Entry{op0.Height - 1, op0.Time, op0.Tx}) }, nil, nil, ErrSequence},
		{"op time differs", func(c *Control) {
			last := c.Ops[len(c.Ops)-1]
			c.Ops = append(c.Ops, Entry{last.Height, last.Time + 1, op0.Tx})
		}, nil, nil, ErrSequence},
		{"op empty tx", func(c *Control) { c.Ops[0].Tx = nil }, nil, nil, ErrControl},
		{"trailing", nil, func(b []byte) []byte { return append(b, 0) }, nil, ErrControl},
	} {
		c := f.control
		c.Regenesis = slices.Clone(c.Regenesis)
		c.Ops = slices.Clone(c.Ops)
		if tc.edit != nil {
			tc.edit(&c)
		}
		b := c.Append(nil)
		if tc.raw != nil {
			b = tc.raw(b)
		}
		q := p
		if tc.params != nil {
			tc.params(&q)
		}
		if _, err := DecodeControl(b, &q, bounds); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
	b := f.control.Append(nil)
	for n := range len(b) {
		if _, err := DecodeControl(b[:n], &p, bounds); err == nil {
			t.Fatalf("truncated to %d bytes: accepted", n)
		}
	}
}

func readPages(p *Params, b Bounds, pages [][]byte) ([]Entry, error) {
	var r PageReader
	r.Reset(p, b)
	var out []Entry
	for _, page := range pages {
		if err := r.Open(page); err != nil {
			return out, err
		}
		for e, ok := r.Next(); ok; e, ok = r.Next() {
			out = append(out, e)
		}
		if r.Err() != nil {
			return out, r.Err()
		}
	}
	return out, nil
}

func rawPage(entries ...Entry) []byte {
	b := codec.AppendArray(nil, uint64(len(entries)))
	for i := range entries {
		b = appendEntry(b, &entries[i])
	}
	return b
}

func TestPagesRoundTrip(t *testing.T) {
	p := smallParams()
	f := loadFixture(t, 400)
	pages := f.pages(t, &p)
	if len(pages) < 2 {
		t.Fatalf("%d pages; want several", len(pages))
	}
	for i, page := range pages {
		if len(page) > p.PageBytes {
			t.Fatalf("page %d: %d bytes", i, len(page))
		}
	}
	got, err := readPages(&p, f.head.Bounds(), pages)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(f.entries) {
		t.Fatalf("%d entries, want %d", len(got), len(f.entries))
	}
	for i := range got {
		if got[i].Height != f.entries[i].Height || got[i].Time != f.entries[i].Time || !bytes.Equal(got[i].Tx, f.entries[i].Tx) {
			t.Fatalf("entry %d differs", i)
		}
	}
}

func TestPagesRandomRoundTrip(t *testing.T) {
	for seed := range uint64(200) {
		rng := rand.New(rand.NewPCG(seed, 1))
		p := smallParams()
		p.PageBytes = 1<<16 + rng.IntN(1<<16)
		h, tm := uint64(1+rng.IntN(5)), uint64(1+rng.IntN(1000))
		var entries []Entry
		for range rng.IntN(600) {
			if rng.IntN(3) == 0 {
				h += uint64(1 + rng.IntN(3))
				tm += uint64(rng.IntN(2))
			}
			entries = append(entries, Entry{h, tm, bytes.Repeat([]byte{byte(rng.Uint32())}, 1+rng.IntN(2000))})
		}
		bounds := Bounds{h + 1, tm + 1}
		if rng.IntN(2) == 0 {
			bounds = Bounds{h, tm}
		}
		w := NewPageWriter(&p, bounds)
		for _, e := range entries {
			if err := w.Add(e); err != nil {
				t.Fatalf("seed %d: %v", seed, err)
			}
		}
		pages := w.Pages()
		if (len(pages) == 0) != (len(entries) == 0) || w.Count() != uint64(len(entries)) {
			t.Fatalf("seed %d: %d pages for %d entries", seed, len(pages), len(entries))
		}
		got, err := readPages(&p, bounds, pages)
		if err != nil {
			t.Fatalf("seed %d: %v", seed, err)
		}
		if len(got) != len(entries) {
			t.Fatalf("seed %d: %d of %d entries", seed, len(got), len(entries))
		}
		for i := range got {
			if got[i].Height != entries[i].Height || got[i].Time != entries[i].Time || !bytes.Equal(got[i].Tx, entries[i].Tx) {
				t.Fatalf("seed %d: entry %d differs", seed, i)
			}
		}
		for i, page := range pages {
			if len(page) > p.PageBytes {
				t.Fatalf("seed %d: page %d is %d bytes", seed, i, len(page))
			}
		}
	}
}

func TestPageMalformed(t *testing.T) {
	p := smallParams()
	b := Bounds{Height: 10, Time: 100}
	tx := []byte{1, 2, 3}
	ok := Entry{5, 50, tx}
	for _, tc := range []struct {
		name  string
		pages [][]byte
		want  error
	}{
		{"empty page", [][]byte{rawPage()}, ErrPage},
		{"not an array", [][]byte{{0x40}}, ErrPage},
		{"no bytes", [][]byte{{}}, ErrPage},
		{"count over bytes", [][]byte{{0x98, 0xff}}, ErrPage},
		{"short entry", [][]byte{codec.AppendUint(codec.AppendUint(codec.AppendArray(codec.AppendArray(nil, 1), 2), 5), 50)}, ErrPage},
		{"long entry", [][]byte{codec.AppendUint(codec.AppendBytes(codec.AppendUint(codec.AppendUint(codec.AppendArray(codec.AppendArray(nil, 1), 4), 5), 50), tx), 0)}, ErrPage},
		{"empty tx", [][]byte{rawPage(Entry{5, 50, nil})}, ErrPage},
		{"tx as text", [][]byte{bytes.Replace(rawPage(ok), []byte{0x43, 1, 2, 3}, []byte{0x63, 1, 2, 3}, 1)}, ErrPage},
		{"height 0", [][]byte{rawPage(Entry{0, 50, tx})}, ErrSequence},
		{"time 0", [][]byte{rawPage(Entry{5, 0, tx})}, ErrSequence},
		{"beyond H", [][]byte{rawPage(Entry{11, 100, tx})}, ErrSequence},
		{"after time H", [][]byte{rawPage(Entry{9, 101, tx})}, ErrSequence},
		{"H off time", [][]byte{rawPage(Entry{10, 99, tx})}, ErrSequence},
		{"height down", [][]byte{rawPage(ok, Entry{4, 50, tx})}, ErrSequence},
		{"height down across pages", [][]byte{rawPage(ok), rawPage(Entry{4, 50, tx})}, ErrSequence},
		{"same height other time", [][]byte{rawPage(ok, Entry{5, 51, tx})}, ErrSequence},
		{"same height other time across pages", [][]byte{rawPage(ok), rawPage(Entry{5, 49, tx})}, ErrSequence},
		{"time down", [][]byte{rawPage(ok, Entry{6, 49, tx})}, ErrSequence},
		{"trailing", [][]byte{append(rawPage(ok), 0)}, ErrPage},
		{"trailing entry", [][]byte{append(rawPage(ok), rawPage(ok)[1:]...)}, ErrPage},
		{"page bytes", [][]byte{rawPage(Entry{5, 50, make([]byte, p.PageBytes)})}, ErrLimit},
	} {
		if _, err := readPages(&p, b, tc.pages); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
	accepted := [][]byte{rawPage(ok, ok, Entry{6, 50, tx}), rawPage(Entry{6, 50, tx}, Entry{10, 100, tx})}
	if got, err := readPages(&p, b, accepted); err != nil || len(got) != 5 {
		t.Fatalf("valid pages: %d, %v", len(got), err)
	}
	few := p
	few.MaxOps = 4
	if _, err := readPages(&few, b, accepted); !errors.Is(err, ErrLimit) {
		t.Errorf("max ops: %v", err)
	}
	var r PageReader
	r.Reset(&p, b)
	if err := r.Open(rawPage(ok, ok)); err != nil {
		t.Fatal(err)
	}
	r.Next()
	if err := r.Open(rawPage(ok)); !errors.Is(err, ErrPage) {
		t.Errorf("open before the page is read: %v", err)
	}
	if err := r.Open(rawPage(ok)); !errors.Is(err, ErrPage) {
		t.Errorf("open after a failure: %v", err)
	}
	page := rawPage(ok, Entry{6, 60, tx})
	for n := range len(page) {
		if got, err := readPages(&p, b, [][]byte{page[:n]}); err == nil {
			t.Fatalf("truncated to %d bytes: accepted %d entries", n, len(got))
		}
	}
}

func TestPageWriterRefuses(t *testing.T) {
	p := smallParams()
	b := Bounds{Height: 10, Time: 100}
	tx := []byte{1}
	w := NewPageWriter(&p, b)
	if err := w.Add(Entry{5, 50, nil}); !errors.Is(err, ErrPage) {
		t.Errorf("empty tx: %v", err)
	}
	if err := w.Add(Entry{5, 50, make([]byte, p.PageBytes)}); !errors.Is(err, ErrLimit) {
		t.Errorf("oversized tx: %v", err)
	}
	if err := w.Add(Entry{5, 50, tx}); err != nil {
		t.Fatal(err)
	}
	for _, e := range []Entry{{4, 50, tx}, {5, 51, tx}, {6, 49, tx}, {11, 100, tx}, {10, 99, tx}, {0, 1, tx}} {
		if err := w.Add(e); !errors.Is(err, ErrSequence) {
			t.Errorf("%v: %v", e, err)
		}
	}
	if err := w.Add(Entry{6, 50, tx}); err != nil {
		t.Fatalf("a refused entry moved the writer: %v", err)
	}
	few := p
	few.MaxOps = 1
	w = NewPageWriter(&few, b)
	if err := w.Add(Entry{5, 50, tx}); err != nil {
		t.Fatal(err)
	}
	if err := w.Add(Entry{5, 50, tx}); !errors.Is(err, ErrLimit) {
		t.Errorf("max ops: %v", err)
	}
	if pages := w.Pages(); len(pages) != 1 {
		t.Fatalf("%d pages", len(pages))
	}
}

func TestPageWriterFillsPages(t *testing.T) {
	p := smallParams()
	b := Bounds{Height: 1 << 20, Time: 1 << 30}
	w := NewPageWriter(&p, b)
	tx := make([]byte, 1000)
	for i := range 300 {
		if err := w.Add(Entry{uint64(i + 1), uint64(i + 1), tx}); err != nil {
			t.Fatal(err)
		}
	}
	pages := w.Pages()
	for i, page := range pages[:len(pages)-1] {
		if len(page) > p.PageBytes || len(page)+1010 <= p.PageBytes {
			t.Fatalf("page %d: %d bytes of %d", i, len(page), p.PageBytes)
		}
	}
}

func TestPageReadNoAllocs(t *testing.T) {
	p := DefaultParams()
	f := loadFixture(t, 400)
	pages := f.pages(t, &p)
	var r PageReader
	allocs := testing.AllocsPerRun(20, func() {
		r.Reset(&p, f.head.Bounds())
		for _, page := range pages {
			_ = r.Open(page)
			for _, ok := r.Next(); ok; _, ok = r.Next() {
			}
		}
	})
	if allocs != 0 || r.Err() != nil || r.Count() != uint64(len(f.entries)) {
		t.Fatalf("%v allocations, %v, %d entries", allocs, r.Err(), r.Count())
	}
}

func TestFileV2RoundTrip(t *testing.T) {
	for _, p := range []Params{DefaultParams(), smallParams()} {
		f := loadFixture(t, 400)
		file := f.file(t, &p)
		b := file.Append(nil)
		back, err := DecodeFileV2(b, &p)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(back.Append(nil), b) || back.Manifest.Hash() != file.Manifest.Hash() {
			t.Fatal("file does not round-trip")
		}
		if v, err := FileVersion(b); err != nil || v != FileVersionV2 {
			t.Fatalf("version %d, %v", v, err)
		}
		if back.Manifest.OpsCount != uint64(len(f.entries)) || len(back.Pages()) == 0 || len(back.Chunks()) != f.meta.Chunks() ||
			!bytes.Equal(back.ControlPart(), f.control.Append(nil)) || len(back.Control.Ops) != len(f.control.Ops) {
			t.Fatal("file parts differ")
		}
		for i := range back.Parts {
			if PartHash(back.Kind(i), i, back.Parts[i]) != back.Manifest.PartHashes[i] {
				t.Fatalf("part %d", i)
			}
		}
		got, err := readPages(&p, back.Manifest.Bounds(), back.Pages())
		if err != nil || len(got) != len(f.entries) {
			t.Fatalf("pages: %d, %v", len(got), err)
		}
		r, err := NewRestorer(back.Meta, back.Manifest.AppHash)
		if err != nil {
			t.Fatal(err)
		}
		for i, c := range back.Chunks() {
			if err := r.Apply(i, c); err != nil {
				t.Fatal(err)
			}
		}
		if s, err := r.Finish(); err != nil || s.AppHash() != f.head.AppHash {
			t.Fatalf("restore: %v", err)
		}
	}
}

func TestFileV2NoOps(t *testing.T) {
	p := DefaultParams()
	f := loadFixture(t, 400)
	file, err := NewFileV2(f.head, f.meta, f.chunks, f.control, nil, &p)
	if err != nil {
		t.Fatal(err)
	}
	back, err := DecodeFileV2(file.Append(nil), &p)
	if err != nil || len(back.Pages()) != 0 || back.Manifest.OpsCount != 0 {
		t.Fatalf("%v", err)
	}
}

func rehash(f *FileV2) {
	ph := newPartHasher()
	for i := range f.Parts {
		f.Manifest.PartHashes[i] = ph.hash(f.Kind(i), i, f.Parts[i])
	}
}

func TestFileV2Malformed(t *testing.T) {
	p := smallParams()
	f := loadFixture(t, 400)
	base := f.file(t, &p)
	pages := len(base.Pages())
	chunks := len(base.Chunks())
	ctl := chunks + 1
	for _, tc := range []struct {
		name   string
		edit   func(*FileV2)
		raw    func([]byte) []byte
		params func(*Params)
		want   error
	}{
		{"meta part", func(f *FileV2) { f.Parts[0] = flip(f.Parts[0], 3) }, nil, nil, ErrPartHash},
		{"chunk part", func(f *FileV2) { f.Parts[1] = flip(f.Parts[1], 7) }, nil, nil, ErrPartHash},
		{"last chunk", func(f *FileV2) { f.Parts[chunks] = flip(f.Parts[chunks], 0) }, nil, nil, ErrPartHash},
		{"control part", func(f *FileV2) { f.Parts[ctl] = flip(f.Parts[ctl], 9) }, nil, nil, ErrPartHash},
		{"first page", func(f *FileV2) { f.Parts[ctl+1] = flip(f.Parts[ctl+1], 40) }, nil, nil, ErrPartHash},
		{"last page", func(f *FileV2) { f.Parts[len(f.Parts)-1] = flip(f.Parts[len(f.Parts)-1], 40) }, nil, nil, ErrPartHash},
		{"part hash", func(f *FileV2) { f.Manifest.PartHashes[ctl+1][0] ^= 1 }, nil, nil, ErrPartHash},
		{"part kind", func(f *FileV2) { f.Manifest.PartHashes[ctl] = PartHash(PartPage, ctl, f.Parts[ctl]) }, nil, nil, ErrPartHash},
		{"part index", func(f *FileV2) { f.Manifest.PartHashes[ctl+1] = PartHash(PartPage, ctl+2, f.Parts[ctl+1]) }, nil, nil, ErrPartHash},
		{"pages swapped", func(f *FileV2) {
			f.Parts[ctl+1], f.Parts[ctl+2] = f.Parts[ctl+2], f.Parts[ctl+1]
			rehash(f)
		}, nil, nil, ErrSequence},
		{"page dropped", func(f *FileV2) {
			f.Parts = f.Parts[:len(f.Parts)-1]
			f.Manifest.PartHashes = f.Manifest.PartHashes[:len(f.Parts)]
		}, nil, nil, ErrParts},
		{"page dropped from parts", func(f *FileV2) { f.Parts = f.Parts[:len(f.Parts)-1] }, nil, nil, ErrParts},
		{"all pages dropped", func(f *FileV2) {
			f.Parts = f.Parts[:ctl+1]
			f.Manifest.PartHashes = f.Manifest.PartHashes[:ctl+1]
		}, nil, nil, ErrParts},
		{"page empty", func(f *FileV2) {
			f.Parts = append(f.Parts, rawPage())
			f.Manifest.PartHashes = append(f.Manifest.PartHashes, [sha256.Size]byte{})
			rehash(f)
		}, nil, nil, ErrPage},
		{"ops count up", func(f *FileV2) { f.Manifest.OpsCount++ }, nil, nil, ErrParts},
		{"ops count down", func(f *FileV2) { f.Manifest.OpsCount-- }, nil, nil, ErrParts},
		{"ops count 0", func(f *FileV2) { f.Manifest.OpsCount = 0 }, nil, nil, ErrParts},
		{"meta hash", func(f *FileV2) { f.Manifest.MetaHash[0] ^= 1 }, nil, nil, ErrPartHash},
		{"meta part hash", func(f *FileV2) { f.Manifest.PartHashes[0][0] ^= 1 }, nil, nil, ErrPartHash},
		{"counts", func(f *FileV2) { f.Manifest.Counts[state.SectionFacts]++ }, nil, nil, ErrParts},
		{"app hash", func(f *FileV2) { f.Manifest.AppHash[0] ^= 1 }, nil, nil, ErrParts},
		{"regenesis number", func(f *FileV2) { f.Manifest.Regenesis = 2 }, nil, nil, ErrParts},
		{"chain id", func(f *FileV2) { f.Manifest.ChainID = []byte("writ-other") }, nil, nil, ErrParts},
		{"bad meta", func(f *FileV2) {
			f.Parts[0] = append(slices.Clone(f.Parts[0]), 0)
			f.Manifest.MetaHash = sha256.Sum256(f.Parts[0])
			rehash(f)
		}, nil, nil, ErrParts},
		{"chunk bytes", nil, nil, func(p *Params) { p.ChunkBytes = 1 << 10 }, ErrLimit},
		{"page bytes", nil, nil, func(p *Params) { p.PageBytes = len(base.Parts[ctl+1]) - 1 }, ErrLimit},
		{"meta bytes", nil, nil, func(p *Params) { p.MaxManifestBytes = len(base.Parts[0]) - 1 }, ErrLimit},
		{"control bytes", nil, nil, func(p *Params) { p.MaxControlBytes = len(base.Parts[ctl]) - 1 }, ErrLimit},
		{"max ops", nil, nil, func(p *Params) { p.MaxOps = int(base.Manifest.OpsCount) - 1 }, ErrLimit},
		{"max parts", nil, nil, func(p *Params) { p.MaxParts = len(base.Parts) - 1 }, ErrLimit},
		{"fields", nil, func(b []byte) []byte { b[0]--; return b }, nil, ErrFile},
		{"version 1", nil, func(b []byte) []byte { b[1] = 1; return b }, nil, ErrVersion},
		{"version 3", nil, func(b []byte) []byte { b[1] = 3; return b }, nil, ErrVersion},
		{"trailing", nil, func(b []byte) []byte { return append(b, 0) }, nil, ErrFile},
	} {
		file := base
		file.Parts = slices.Clone(base.Parts)
		file.Manifest.PartHashes = slices.Clone(base.Manifest.PartHashes)
		if tc.edit != nil {
			tc.edit(&file)
		}
		b := file.Append(nil)
		if tc.raw != nil {
			b = tc.raw(b)
		}
		q := p
		if tc.params != nil {
			tc.params(&q)
		}
		if _, err := DecodeFileV2(b, &q); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
	if pages < 2 {
		t.Fatalf("%d pages; the table needs two", pages)
	}
}

func TestFileV2Truncated(t *testing.T) {
	p := DefaultParams()
	f := loadFixture(t, 40)
	file := f.file(t, &p)
	b := file.Append(nil)
	for n := range len(b) {
		if n > 512 && n%61 != 0 && n != len(b)-1 {
			continue
		}
		if _, err := DecodeFileV2(b[:n], &p); err == nil {
			t.Fatalf("truncated to %d bytes: accepted", n)
		}
	}
}

func TestNewFileV2Refuses(t *testing.T) {
	p := smallParams()
	f := loadFixture(t, 400)
	pages := f.pages(t, &p)
	for _, tc := range []struct {
		name string
		run  func() error
		want error
	}{
		{"missing chunk", func() error {
			_, err := NewFileV2(f.head, f.meta, f.chunks[1:], f.control, pages, &p)
			return err
		}, ErrParts},
		{"pages out of order", func() error {
			_, err := NewFileV2(f.head, f.meta, f.chunks, f.control, [][]byte{pages[1], pages[0]}, &p)
			return err
		}, ErrSequence},
		{"nil regenesis record", func() error {
			c := f.control
			c.Regenesis = []RegenEntry{{Height: 1}}
			_, err := NewFileV2(f.head, f.meta, f.chunks, c, pages, &p)
			return err
		}, ErrControl},
		{"no anchors", func() error {
			h := f.head
			h.AnchorsPrev = op.Anchors{}
			_, err := NewFileV2(h, f.meta, f.chunks, f.control, pages, &p)
			return err
		}, ErrManifest},
		{"bad page", func() error {
			_, err := NewFileV2(f.head, f.meta, f.chunks, f.control, [][]byte{{0x40}}, &p)
			return err
		}, ErrPage},
	} {
		if err := tc.run(); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
}

func flip(b []byte, i int) []byte {
	c := slices.Clone(b)
	c[i%len(c)] ^= 0x80
	return c
}

func TestV1StillReadable(t *testing.T) {
	p := DefaultParams()
	f := loadFixture(t, 400)
	var tk Taker
	v1 := tk.File(f.state, f.head.Height, f.head.Time, 6, 1<<20)
	b := v1.Append(nil)
	if v, err := FileVersion(b); err != nil || v != FileVersionV1 {
		t.Fatalf("version %d, %v", v, err)
	}
	back, err := DecodeFile(b)
	if err != nil {
		t.Fatal(err)
	}
	s, err := back.State()
	if err != nil || s.AppHash() != f.head.AppHash || !bytes.Equal(back.Append(nil), b) {
		t.Fatalf("v1 file: %v", err)
	}
	if _, err := DecodeFileV2(b, &p); !errors.Is(err, ErrVersion) {
		t.Fatalf("v1 bytes as v2: %v", err)
	}
	v2file := f.file(t, &p)
	v2 := v2file.Append(nil)
	if _, err := DecodeFile(v2); !errors.Is(err, ErrFile) {
		t.Fatalf("v2 bytes as v1: %v", err)
	}
	for _, b := range [][]byte{nil, {0x80}, {0x83, 0x03}, {0x40}} {
		if _, err := FileVersion(b); !errors.Is(err, ErrVersion) {
			t.Fatalf("%x: %v", b, err)
		}
	}
}

func TestFileV2ControlAndPagesShareTime(t *testing.T) {
	p := smallParams()
	f := loadFixture(t, 400)
	t0 := f.head.Time - 1000
	tx := []byte{1}
	page := rawPage(Entry{4, t0 + 150, tx}, Entry{5, t0 + 160, tx}, Entry{6, t0 + 170, tx})
	for _, tc := range []struct {
		name string
		ops  []Entry
		want error
	}{
		{"same height", []Entry{{5, t0 + 160, tx}}, nil},
		{"before pages", []Entry{{2, t0 + 100, tx}, {4, t0 + 150, tx}}, nil},
		{"after pages", []Entry{{6, t0 + 170, tx}, {9, t0 + 200, tx}}, nil},
		{"other time at a height", []Entry{{5, t0 + 100, tx}}, ErrSequence},
		{"time down after pages", []Entry{{7, t0 + 160, tx}}, ErrSequence},
		{"time up before pages", []Entry{{3, t0 + 151, tx}}, ErrSequence},
	} {
		c := f.control
		c.Ops = tc.ops
		file, err := NewFileV2(f.head, f.meta, f.chunks, c, [][]byte{page}, &p)
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: new: %v, want %v", tc.name, err, tc.want)
		}
		if err != nil {
			continue
		}
		if _, err := DecodeFileV2(file.Append(nil), &p); err != nil {
			t.Errorf("%s: decode: %v", tc.name, err)
		}
	}
}

func TestControlCountBoundsAllocation(t *testing.T) {
	p := DefaultParams()
	p.MaxControlOps = 1 << 24
	f := loadFixture(t, 400)
	c := Control{GenesisHash: f.control.GenesisHash, Genesis: f.control.Genesis}
	b := c.Append(nil)
	b = append(b[:len(b)-1], codec.AppendArray(nil, 1<<19)...)
	b = append(b, make([]byte, 1<<20)...)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	_, err := DecodeControl(b, &p, f.head.Bounds())
	runtime.ReadMemStats(&after)
	if !errors.Is(err, ErrControl) {
		t.Fatalf("%v", err)
	}
	if grown := after.TotalAlloc - before.TotalAlloc; grown > 1<<20 {
		t.Fatalf("decoder allocated %d bytes for a %d-byte part", grown, len(b))
	}
}

package ledger

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/draft"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
)

func follower(t *testing.T, src *dev) (string, *Ledger) {
	t.Helper()
	g := src.l.Genesis()
	dir := filepath.Join(t.TempDir(), "chain")
	if err := Init(dir, &g); err != nil {
		t.Fatal(err)
	}
	return dir, reopened(t, dir)
}

func reopened(t *testing.T, dir string) *Ledger {
	t.Helper()
	l, err := OpenTracked(dir, fold.Ed25519P256{})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestSparseHeights(t *testing.T) {
	src := newDev(t)
	admin := gen(t)
	dir, l := follower(t, src)
	grant := src.grant(&admin, 1)
	if err := l.ApplyAt(7, [][]byte{grant}, start+70); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name   string
		height uint64
		err    error
	}{
		{"the same height", 7, ErrHeight},
		{"a lower height", 3, ErrHeight},
	} {
		if err := l.ApplyAt(c.height, nil, start+80); err != c.err {
			t.Errorf("%s: %v", c.name, err)
		}
		if err := l.Tick(c.height, start+80); err != c.err {
			t.Errorf("tick, %s: %v", c.name, err)
		}
	}
	if err := l.Tick(9, start+60); err != fold.ErrTime {
		t.Fatalf("a tick back in time: %v", err)
	}
	if err := l.ApplyAt(9, nil, start+60); err != fold.ErrTime {
		t.Fatalf("a block back in time: %v", err)
	}
	if err := l.Tick(12, start+120); err != nil {
		t.Fatal(err)
	}
	if err := l.ApplyAt(13, nil, start+130); err != nil {
		t.Fatalf("the ledger stopped after refused steps: %v", err)
	}
	if err := l.Tick(15, start+150); err != nil {
		t.Fatal(err)
	}
	in, ok := l.Included(op.KeyID{}, 1)
	if !ok || in.Height != 7 || in.Time != start+70 {
		t.Fatalf("inclusion at the real height: %+v %v", in, ok)
	}
	h := l.State().AppHash()
	r := reopened(t, dir)
	if r.Height() != 15 || r.Time() != start+150 || r.State().AppHash() != h {
		t.Fatalf("reopened at %d, %d", r.Height(), r.Time())
	}
	if in, ok := r.Included(op.KeyID{}, 1); !ok || in.Height != 7 {
		t.Fatalf("reopened inclusion: %+v %v", in, ok)
	}
}

func TestCheckpointOnlyForItsState(t *testing.T) {
	src := newDev(t)
	admin := gen(t)
	dir, l := follower(t, src)
	if err := l.Tick(5, start+50); err != nil {
		t.Fatal(err)
	}
	cp, err := os.ReadFile(filepath.Join(dir, checkpointFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := l.ApplyAt(6, [][]byte{src.grant(&admin, 1)}, start+60); err != nil {
		t.Fatal(err)
	}
	var other [32]byte
	other[0] = 1
	for _, c := range []struct {
		name         string
		file         []byte
		height, time uint64
	}{
		{"an older checkpoint", cp, 6, start + 60},
		{"another state", appendCheckpoint(nil, 9, start+90, other), 6, start + 60},
		{"torn", cp[:len(cp)-3], 6, start + 60},
		{"empty", nil, 6, start + 60},
		{"time before the last block", appendCheckpoint(nil, 9, start+59, l.State().AppHash()), 6, start + 60},
		{"ahead of the last block", appendCheckpoint(nil, 9, start+90, l.State().AppHash()), 9, start + 90},
	} {
		if err := os.WriteFile(filepath.Join(dir, checkpointFile), c.file, 0o600); err != nil {
			t.Fatal(err)
		}
		if r := reopened(t, dir); r.Height() != c.height || r.Time() != c.time {
			t.Errorf("%s: reopened at %d, %d", c.name, r.Height(), r.Time())
		}
	}
}

func TestOldRecordsReplay(t *testing.T) {
	src := newDev(t)
	admin, node := gen(t), gen(t)
	dir, l := follower(t, src)
	grant := src.grant(&admin, 1)
	src.block(start+10, grant)
	h1 := src.l.State().AppHash()
	old := codec.AppendArray(nil, 3)
	old = codec.AppendUint(old, start+10)
	old = codec.AppendArray(old, 1)
	old = codec.AppendBytes(old, grant)
	old = codec.AppendBytes(old, h1[:])
	if err := os.WriteFile(filepath.Join(dir, BlocksFile), old, 0o600); err != nil {
		t.Fatal(err)
	}
	l = reopened(t, dir)
	if l.Height() != 1 || l.State().AppHash() != h1 {
		t.Fatalf("an old record: height %d", l.Height())
	}
	if err := l.ApplyAt(4, [][]byte{src.enroll(&admin, &node, 1)}, start+40); err != nil {
		t.Fatal(err)
	}
	if r := reopened(t, dir); r.Height() != 4 || r.State().AppHash() != l.State().AppHash() {
		t.Fatalf("old and new records: height %d", r.Height())
	}
}

func TestTamperedHeightsAreRejected(t *testing.T) {
	src := newDev(t)
	admin := gen(t)
	dir, l := follower(t, src)
	grant := src.grant(&admin, 1)
	if err := l.ApplyAt(5, [][]byte{grant}, start+50); err != nil {
		t.Fatal(err)
	}
	h := l.State().AppHash()
	for _, c := range []struct {
		name string
		log  []byte
	}{
		{"height not above the base", appendBlock(nil, 0, start+50, [][]byte{grant}, h, false)},
		{"heights not increasing", append(appendBlock(nil, 5, start+50, [][]byte{grant}, h, false), appendBlock(nil, 5, start+60, nil, h, false)...)},
		{"a catch-up flag set to false", func() []byte {
			b := appendBlock(nil, 5, start+50, [][]byte{grant}, h, true)
			b[len(b)-1] = 0xf4
			return b
		}()},
		{"too many fields", func() []byte {
			b := appendBlock(nil, 5, start+50, [][]byte{grant}, h, true)
			b[0] = 0x86
			return append(b, 0)
		}()},
	} {
		if err := os.WriteFile(filepath.Join(dir, BlocksFile), c.log, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenTracked(dir, fold.Ed25519P256{}); err != ErrLog {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestCatchUp(t *testing.T) {
	src := newDev(t)
	admin, node, other := gen(t), gen(t), gen(t)
	dir, l := follower(t, src)
	if err := l.ApplyAt(2, [][]byte{src.grant(&admin, 1)}, start+20); err != nil {
		t.Fatal(err)
	}
	live := l.State().AppHash()
	c, err := l.CatchUp()
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		name string
		err  error
	}{
		{"the live ledger applies", l.ApplyAt(3, [][]byte{src.enroll(&admin, &other, 1)}, start+30)},
		{"the live ledger ticks", l.Tick(3, start+30)},
		{"a second catch-up", func() error { _, err := l.CatchUp(); return err }()},
		{"a catch-up of a catch-up", func() error { _, err := c.CatchUp(); return err }()},
		{"a ledger promotes itself", l.Promote(l)},
	} {
		if step.err != ErrCatchUp {
			t.Errorf("%s while a catch-up runs: %v", step.name, step.err)
		}
	}
	if err := c.ApplyAt(5, [][]byte{src.enroll(&admin, &node, 1)}, start+50); err != nil {
		t.Fatal(err)
	}
	if err := c.Tick(8, start+80); err != nil {
		t.Fatal(err)
	}
	if l.Height() != 2 || l.State().AppHash() != live {
		t.Fatal("a catch-up changed the live ledger")
	}
	if r := reopened(t, dir); r.Height() != 2 || r.State().AppHash() != live {
		t.Fatalf("after a crash during a catch-up: height %d", r.Height())
	}
	if _, err := os.Stat(filepath.Join(dir, catchUpFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a catch-up file left after a reopen: %v", err)
	}

	l = reopened(t, dir)
	c, err = l.CatchUp()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.ApplyAt(5, [][]byte{src.enroll(&admin, &node, 1)}, start+50); err != nil {
		t.Fatal(err)
	}
	if err := c.Tick(8, start+80); err != nil {
		t.Fatal(err)
	}
	if err := l.Promote(c); err != nil {
		t.Fatal(err)
	}
	if l.Height() != 8 || l.Time() != start+80 || l.State().AppHash() != c.State().AppHash() {
		t.Fatalf("the live ledger after the promotion: height %d", l.Height())
	}
	if err := c.Tick(9, start+90); err != ErrBroken {
		t.Fatalf("a promoted catch-up went on: %v", err)
	}
	if _, ok := l.Included(pub(&admin).ID(), 1); ok {
		t.Fatal("an operation from a catch-up counts as verified at its height")
	}
	if in, ok := l.Included(op.KeyID{}, 1); !ok || in.Height != 2 {
		t.Fatalf("an operation from before the catch-up lost its inclusion: %+v %v", in, ok)
	}
	r := reopened(t, dir)
	if r.Height() != 8 || r.Time() != start+80 || r.State().AppHash() != l.State().AppHash() {
		t.Fatalf("after the promotion: height %d", r.Height())
	}
	if _, ok := r.Included(pub(&admin).ID(), 1); ok {
		t.Fatal("a reopened ledger counts an operation from a catch-up as verified")
	}
	if err := l.ApplyAt(10, nil, start+100); err != nil {
		t.Fatalf("the promoted ledger does not go on: %v", err)
	}
	if r := reopened(t, dir); r.Height() != 10 {
		t.Fatalf("the promoted ledger wrote elsewhere: height %d", r.Height())
	}

	stale := c
	c, err = l.CatchUp()
	if err != nil {
		t.Fatal(err)
	}
	if err := stale.Discard(); err != ErrCatchUp {
		t.Fatalf("a promoted catch-up was discarded: %v", err)
	}
	if err := l.Tick(10, start+100); err != ErrCatchUp {
		t.Fatalf("a stale discard unfroze the live ledger: %v", err)
	}
	if err := c.Discard(); err != nil {
		t.Fatal(err)
	}
	if err := c.Tick(20, start+200); err != ErrBroken {
		t.Fatalf("a discarded catch-up went on: %v", err)
	}
	if err := l.Tick(11, start+110); err != nil {
		t.Fatalf("the live ledger stays frozen after a discard: %v", err)
	}
	next, err := l.CatchUp()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Discard(); err != ErrCatchUp {
		t.Fatalf("a catch-up discarded twice: %v", err)
	}
	if err := next.ApplyAt(12, nil, start+120); err != nil {
		t.Fatalf("a second discard broke the next catch-up: %v", err)
	}
	if err := next.Discard(); err != nil {
		t.Fatal(err)
	}
	if r := reopened(t, dir); r.Height() != 11 {
		t.Fatalf("a discarded catch-up changed the ledger: height %d", r.Height())
	}
	broken, err := l.CatchUp()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, catchUpFile)); err != nil {
		t.Fatal(err)
	}
	if err := broken.ApplyAt(13, nil, start+130); err != ErrBroken {
		t.Fatalf("a catch-up without its file: %v", err)
	}
	if err := broken.Discard(); err != nil {
		t.Fatalf("a broken catch-up is not discarded: %v", err)
	}
	if err := l.Tick(14, start+140); err != nil {
		t.Fatalf("the live ledger stays frozen after a broken catch-up: %v", err)
	}
}

func TestCheckpointBehindAnEmptyBlock(t *testing.T) {
	src := newDev(t)
	dir, l := follower(t, src)
	if err := l.Tick(5, start+50); err != nil {
		t.Fatal(err)
	}
	if err := l.ApplyAt(6, nil, start+50); err != nil {
		t.Fatal(err)
	}
	if r := reopened(t, dir); r.Height() != 6 {
		t.Fatalf("an older checkpoint with the same state and time moved the ledger back to %d", r.Height())
	}
}

func TestAnchorsAfter(t *testing.T) {
	d := &dev{t: t, dir: filepath.Join(t.TempDir(), "dev"), root: gen(t)}
	var anchors []genesis.Anchor
	for i := range 4 {
		k := gen(t)
		anchors = append(anchors, genesis.Anchor{Validator: hex.EncodeToString(bytes.Repeat([]byte{byte(i + 1)}, 32)), Freshness: genesis.KeyOf(pub(&k))})
	}
	g := &genesis.Genesis{ChainID: "writ-dev", Time: start, Params: params.Default(), Threshold: 1, RootKeys: []genesis.Key{genesis.KeyOf(pub(&d.root))}, Anchors: anchors}
	if err := Init(d.dir, g); err != nil {
		t.Fatal(err)
	}
	d.reopen()
	var gone op.ValidatorKey
	copy(gone[:], bytes.Repeat([]byte{1}, 32))
	rm, _ := op.NewValidators(gone)
	add, _ := op.NewAnchors()
	o := op.Op{ChainID: []byte("writ-dev"), Counter: 1, NotAfter: d.l.Time() + params.Day, Kind: op.KindAnchorSet}
	o.Body.AnchorSet = op.AnchorSet{Remove: rm, Add: add}
	lim := d.l.State().Params().Limits
	dr, err := draft.New(&o, op.KeyID{}, &lim)
	if err != nil {
		t.Fatal(err)
	}
	if err := dr.SignRoot(&d.root, 0, 1, rand.Reader); err != nil {
		t.Fatal(err)
	}
	enc, err := dr.AppendEnvelope(nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := d.l.AnchorsAfter(0); !ok || len(got) != 4 {
		t.Fatalf("the genesis set: %d %v", len(got), ok)
	}
	d.block(start + 10)
	d.block(start+20, enc)
	check := func(what string) {
		t.Helper()
		for after, n := range map[uint64]int{0: -1, 1: 4, 2: 3, 9: 3} {
			got, ok := d.l.AnchorsAfter(after)
			if !ok && n != -1 || ok && len(got) != n {
				t.Errorf("%s: anchors after %d: %d %v, want %d", what, after, len(got), ok, n)
			}
		}
	}
	check("applied")
	if err := d.l.Tick(5, start+50); err != nil {
		t.Fatal(err)
	}
	check("after a tick")
	d.reopen()
	check("reopened")
}

func TestCatchUpFromAnotherDisk(t *testing.T) {
	src := newDev(t)
	admin := gen(t)
	dir, l := follower(t, src)
	if err := l.ApplyAt(2, [][]byte{src.grant(&admin, 1)}, start+20); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, BlocksFile), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := l.CatchUp(); err != ErrLog {
		t.Fatalf("a catch-up from a disk that differs from the live ledger: %v", err)
	}
	if err := l.Tick(3, start+30); err != nil {
		t.Fatalf("a refused catch-up froze the live ledger: %v", err)
	}
}

func TestPromoteAfterAMergeThatReportedFailure(t *testing.T) {
	src := newDev(t)
	admin := gen(t)
	dir, l := follower(t, src)
	c, err := l.CatchUp()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.ApplyAt(2, [][]byte{src.grant(&admin, 1)}, start+20); err != nil {
		t.Fatal(err)
	}
	want := c.State().AppHash()
	blocks, err := os.ReadFile(filepath.Join(dir, BlocksFile))
	if err != nil {
		t.Fatal(err)
	}
	caught, err := os.ReadFile(filepath.Join(dir, catchUpFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, BlocksFile), append(blocks, caught...), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := l.Promote(c); err != nil {
		t.Fatal(err)
	}
	if r := reopened(t, dir); r.Height() != 2 || r.State().AppHash() != want {
		t.Fatalf("a retried promote: height %d", r.Height())
	}
}

func TestBatch(t *testing.T) {
	src := newDev(t)
	grants := make([][]byte, 4)
	for i := range grants {
		k := gen(t)
		grants[i] = src.grant(&k, uint64(i+1))
	}
	stop := errors.New("stop")
	for _, c := range []struct {
		name    string
		heights []uint64
		fail    error
		want    error
		height  uint64
	}{
		{"three blocks", []uint64{2, 5, 9}, nil, nil, 9},
		{"stopped after two", []uint64{2, 5}, stop, stop, 5},
		{"a block that does not apply after two", []uint64{2, 5, 5}, nil, ErrHeight, 5},
		{"nothing applied", nil, stop, stop, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir, l := follower(t, src)
			path := filepath.Join(dir, BlocksFile)
			err := l.Batch(func() error {
				for i, h := range c.heights {
					if err := l.ApplyAt(h, [][]byte{grants[i]}, start+10*h); err != nil {
						return err
					}
					if b, _ := os.ReadFile(path); len(b) != 0 {
						t.Fatalf("%d bytes written inside the batch", len(b))
					}
				}
				return c.fail
			})
			if !errors.Is(err, c.want) || (c.want == nil) != (err == nil) {
				t.Fatalf("%v, want %v", err, c.want)
			}
			r := reopened(t, dir)
			if l.Height() != c.height || r.Height() != c.height || r.State().AppHash() != l.State().AppHash() {
				t.Fatalf("height %d, reopened %d, want %d", l.Height(), r.Height(), c.height)
			}
			if err := l.ApplyAt(c.height+1, [][]byte{grants[3]}, start+10*(c.height+1)); err != nil {
				t.Fatal(err)
			}
			if r := reopened(t, dir); r.Height() != c.height+1 {
				t.Fatalf("a block after the batch is not synced on its own: %d", r.Height())
			}
			if err := l.Batch(func() error { return l.ApplyAt(c.height+2, nil, start+10*(c.height+2)) }); err != nil {
				t.Fatal(err)
			}
			if r := reopened(t, dir); r.Height() != c.height+2 || r.State().AppHash() != l.State().AppHash() {
				t.Fatalf("a second batch: %d", r.Height())
			}
		})
	}
	dir, l := follower(t, src)
	if err := os.Chmod(filepath.Join(dir, BlocksFile), 0o400); err != nil {
		t.Fatal(err)
	}
	if err := l.Batch(func() error { return l.ApplyAt(2, [][]byte{grants[0]}, start+20) }); !errors.Is(err, ErrBroken) {
		t.Fatalf("an unwritable file: %v", err)
	}
	if err := os.Chmod(filepath.Join(dir, BlocksFile), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := l.ApplyAt(3, nil, start+30); !errors.Is(err, ErrBroken) {
		t.Fatalf("a ledger whose batch was not written goes on: %v", err)
	}
}

func TestReplayedTable(t *testing.T) {
	src := newDev(t)
	admin, node := gen(t), gen(t)
	dir, l := follower(t, src)
	if err := l.ApplyAt(2, [][]byte{src.grant(&admin, 1)}, start+20); err != nil {
		t.Fatal(err)
	}
	before := l.Chain().Table().Generation()
	c, err := l.CatchUp()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.ApplyAt(5, [][]byte{src.enroll(&admin, &node, 1)}, start+50); err != nil {
		t.Fatal(err)
	}
	if err := l.Promote(c); err != nil {
		t.Fatal(err)
	}
	enrolled := op.FactRef{Author: pub(&admin).ID(), Counter: 1}
	for _, l := range []*Ledger{l, reopened(t, dir)} {
		tb := l.Chain().Table()
		f, ok := l.State().FactByRef(enrolled)
		if !ok || !tb.InForce(f) || tb.Time() != start+50 || tb.Time() != l.Time() {
			t.Fatalf("table at %d, ledger at %d, node %v in force %v", tb.Time(), l.Time(), ok, ok && tb.InForce(f))
		}
		if tb.Generation() == before {
			t.Fatal("the promoted table reuses the generation of the table it replaced")
		}
	}
}

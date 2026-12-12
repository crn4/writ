package ledger

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/internal/osfile"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/snapshot"
	"github.com/crn4/writ/state"
)

const (
	GenesisFile    = "genesis.json"
	BlocksFile     = "blocks"
	baseFile       = "base"
	SnapshotFile   = "snapshot"
	checkpointFile = "checkpoint"
	catchUpFile    = "catchup"
)

var (
	ErrLog      = errors.New("ledger: block log does not replay")
	ErrBroken   = errors.New("ledger: a block was applied but not written; reopen the ledger")
	ErrDiverged = errors.New("ledger: the AppHash after a block differs from the next header")
	ErrHeight   = errors.New("ledger: a block or a header at or below the ledger's height")
	ErrCatchUp  = errors.New("ledger: only a catch-up ledger is promoted")
	ErrSnapshot = errors.New("ledger: the snapshot is not a base for this ledger")
	ErrExists   = errors.New("ledger: the ledger directory already exists")
	ErrSwap     = errors.New("ledger: the old ledger could not be put back after a failed replacement; the next start puts it back")
	errCut      = errors.New("ledger: a torn last record was cut")
)

type opKey struct {
	author  op.KeyID
	counter uint64
}

type Included struct {
	Height  uint64
	Time    uint64
	ID      [32]byte
	Carried bool
}

type Ledger struct {
	dir      string
	genesis  genesis.Genesis
	s        *state.State
	chain    *fold.Chain
	height   uint64
	time     uint64
	included map[opKey]Included
	broken   bool
	lim      op.Limits
	v        fold.Verifier
	log      string
	caught   bool
	parent   *Ledger
	catching bool
	block    uint64
	before   []state.Anchor
	cut      int
	batch    bool
	pending  []byte
	rules    uint64
}

func Init(dir string, g *genesis.Genesis) error {
	if _, err := g.State(); err != nil {
		return err
	}
	b, err := genesis.Marshal(g)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := writeNew(filepath.Join(dir, BlocksFile), nil); err != nil {
		return err
	}
	return replaceFile(filepath.Join(dir, GenesisFile), b, true)
}

func Open(dir string, v fold.Verifier) (*Ledger, error) {
	return openLedger(dir, v, false, fold.Rules)
}

func OpenTracked(dir string, v fold.Verifier) (*Ledger, error) {
	return openLedger(dir, v, true, fold.Rules)
}

func OpenTrackedFor(dir string, v fold.Verifier, rules uint64) (*Ledger, error) {
	return openLedger(dir, v, true, rules)
}

func openLedger(dir string, v fold.Verifier, track bool, rules uint64) (*Ledger, error) {
	if err := os.Remove(filepath.Join(dir, catchUpFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return open(dir, v, true, track, rules)
}

func open(dir string, v fold.Verifier, repair, track bool, rules uint64) (*Ledger, error) {
	st, err := startState(dir)
	if err != nil {
		return nil, err
	}
	g, s, height, t := st.genesis, st.s, st.height, st.time
	l := &Ledger{dir: dir, genesis: g, s: s, height: height, time: t, lim: s.Params().Limits, v: v, log: BlocksFile,
		block: height, before: st.before}
	if track {
		l.included = map[opKey]Included{}
		if st.file != nil {
			if err := l.carry(st.file); err != nil {
				return nil, err
			}
		}
	}
	l.chain = fold.NewReplica(s, v, t)
	l.Implements(rules)
	if err := l.replay(BlocksFile, repair); errors.Is(err, errCut) {
		again, err := open(dir, v, false, track, rules)
		if err != nil {
			return nil, err
		}
		again.cut = l.cut
		return again, nil
	} else if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(filepath.Join(dir, checkpointFile))
	if errors.Is(err, os.ErrNotExist) {
		return l, nil
	}
	if err != nil {
		return nil, err
	}
	d := codec.NewDecoder(b)
	height, t, h, err := decodeCheckpoint(&d)
	if err == nil && height > l.height && t >= l.time && h == l.s.AppHash() {
		if _, err := l.chain.Tick(t); err != nil {
			return nil, err
		}
		l.height, l.time = height, t
	}
	return l, nil
}

func (l *Ledger) replay(name string, repair bool) error {
	path := filepath.Join(l.dir, name)
	log, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	d := codec.NewDecoder(log)
	for d.Offset() < len(log) {
		start := d.Offset()
		if err := l.record(&d); err != nil {
			if !repair || !torn(log[start:], l.height) {
				return err
			}
			if err := truncateSync(path, int64(start)); err != nil {
				return err
			}
			l.cut = len(log) - start
			return errCut
		}
	}
	return nil
}

func (l *Ledger) record(d *codec.Decoder) error {
	height, t, txs, want, caught, err := decodeBlock(d, l.height)
	if err != nil || height <= l.height {
		return ErrLog
	}
	errs := make([]error, len(txs))
	got, err := l.apply(height, txs, t, errs, true, caught)
	if err != nil || got != want {
		return ErrLog
	}
	return nil
}

func torn(rest []byte, prev uint64) bool {
	end := len(rest)
	for end > 0 && rest[end-1] == 0 {
		end--
	}
	if end == 0 {
		return true
	}
	d := codec.NewDecoder(rest[:end])
	if _, _, _, _, _, err := decodeBlock(&d, prev); !errors.Is(err, codec.ErrShort) {
		return false
	}
	for i := 1; i < len(rest); i++ {
		d := codec.NewDecoder(rest[i:])
		if height, _, _, _, _, err := decodeBlock(&d, prev); err == nil && height > prev {
			return false
		}
	}
	return true
}

func truncateSync(path string, size int64) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	if err := f.Truncate(size); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

type opening struct {
	genesis genesis.Genesis
	s       *state.State
	height  uint64
	time    uint64
	before  []state.Anchor
	file    *snapshot.FileV2
}

func startState(dir string) (opening, error) {
	snap, err := os.ReadFile(filepath.Join(dir, SnapshotFile))
	if err == nil {
		if _, err := os.Stat(filepath.Join(dir, baseFile)); !errors.Is(err, os.ErrNotExist) {
			return opening{}, ErrSnapshot
		}
		o, err := snapshotStart(snap)
		if err != nil {
			return opening{}, err
		}
		g, err := os.ReadFile(filepath.Join(dir, GenesisFile))
		if err != nil {
			return opening{}, err
		}
		canon, err := genesis.Marshal(&o.genesis)
		if err != nil {
			return opening{}, err
		}
		if !bytes.Equal(g, canon) {
			return opening{}, ErrSnapshot
		}
		return o, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return opening{}, err
	}
	b, err := os.ReadFile(filepath.Join(dir, baseFile))
	if errors.Is(err, os.ErrNotExist) {
		if b, err = os.ReadFile(filepath.Join(dir, GenesisFile)); err != nil {
			return opening{}, err
		}
		g, err := genesis.Parse(b)
		if err != nil {
			return opening{}, err
		}
		s, err := g.State()
		if err != nil {
			return opening{}, err
		}
		return opening{genesis: g, s: s, time: g.Time, before: slices.Clone(s.Control().Anchors)}, nil
	}
	if err != nil {
		return opening{}, err
	}
	f, err := snapshot.DecodeFile(b)
	if err != nil {
		return opening{}, err
	}
	s, err := f.State()
	if err != nil {
		return opening{}, err
	}
	return opening{s: s, height: f.Height, time: f.Time, before: slices.Clone(s.Control().Anchors)}, nil
}

func snapshotStart(b []byte) (opening, error) {
	p := snapshot.DefaultParams()
	f, err := snapshot.DecodeFileV2(b, &p)
	if err != nil {
		return opening{}, err
	}
	m := &f.Manifest
	if m.Regenesis != 0 {
		return opening{}, ErrSnapshot
	}
	g, _, err := f.Control.Origin()
	if err != nil {
		return opening{}, err
	}
	s, err := f.State()
	if err != nil {
		return opening{}, err
	}
	if !bytes.Equal(s.ChainID(), m.ChainID) || !bytes.Equal(s.ChainID(), []byte(g.ChainID)) {
		return opening{}, ErrSnapshot
	}
	before, err := anchorsBefore(&f, s)
	if err != nil {
		return opening{}, err
	}
	return opening{genesis: g, s: s, height: m.Height, time: m.Time, before: before, file: &f}, nil
}

func anchorsBefore(f *snapshot.FileV2, s *state.State) ([]state.Anchor, error) {
	prev := &f.Manifest.AnchorsPrev
	before := make([]state.Anchor, 0, prev.Len())
	addressed := 0
	for c := prev.Cursor(); c.Next(); {
		a := c.Anchor()
		k, ok := s.KeyByID(a.Freshness.ID())
		if !ok {
			return nil, ErrSnapshot
		}
		before = append(before, state.Anchor{Validator: a.Validator, Freshness: k, Endpoint: a.Endpoint})
		if a.HasEndpoint {
			addressed++
		}
	}
	if addressed == 0 {
		return before, nil
	}
	lim := s.Params().Limits
	var e op.Envelope
	for i := range f.Control.Ops {
		x := &f.Control.Ops[i]
		if err := e.Decode(x.Tx, &lim); err != nil {
			return nil, ErrSnapshot
		}
		if e.Op.Kind != op.KindAnchorSet {
			continue
		}
		for c := e.Op.Body.AnchorSet.Add.Cursor(); c.Next(); {
			a := c.Anchor()
			for j := range before {
				if b := &before[j]; a.HasEndpoint && b.Validator == a.Validator && b.Endpoint == a.Endpoint && s.Key(b.Freshness).ID == a.Freshness.ID() {
					b.Since = x.Time
				}
			}
		}
	}
	return before, nil
}

func InitSnapshot(dir string, b []byte) error {
	o, err := snapshotStart(b)
	if err != nil {
		return err
	}
	canon, err := genesis.Marshal(&o.genesis)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := writeNew(filepath.Join(dir, BlocksFile), nil); err != nil {
		return err
	}
	if err := writeNew(filepath.Join(dir, GenesisFile), canon); err != nil {
		return err
	}
	if err := writeNew(filepath.Join(dir, SnapshotFile), b); err != nil {
		return err
	}
	return osfile.SyncDir(dir)
}

func Install(from, to string) error {
	if _, err := os.Lstat(to); !errors.Is(err, os.ErrNotExist) {
		if err == nil {
			return ErrExists
		}
		return err
	}
	if err := osfile.SyncDir(from); err != nil {
		return err
	}
	if err := os.Rename(from, to); err != nil {
		return err
	}
	return osfile.SyncDir(filepath.Dir(to))
}

var rename = os.Rename

func Replace(from, to string) error {
	old := to + ".old"
	if err := os.RemoveAll(old); err != nil {
		return err
	}
	if err := osfile.SyncDir(from); err != nil {
		return err
	}
	if err := rename(to, old); err != nil {
		return err
	}
	if err := rename(from, to); err != nil {
		if back := rename(old, to); back != nil {
			return errors.Join(ErrSwap, err, back)
		}
		return err
	}
	if err := osfile.SyncDir(filepath.Dir(to)); err == nil {
		os.RemoveAll(old)
	}
	return nil
}

func Restore(dir string) (bool, error) {
	old := dir + ".old"
	if _, err := os.Lstat(old); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if _, err := os.Lstat(dir); err == nil {
		return false, os.RemoveAll(old)
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if err := os.Rename(old, dir); err != nil {
		return false, err
	}
	return true, osfile.SyncDir(filepath.Dir(dir))
}

func InitBase(dir string, base *snapshot.File) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := writeNew(filepath.Join(dir, baseFile), base.Append(nil)); err != nil {
		return err
	}
	return writeNew(filepath.Join(dir, BlocksFile), nil)
}

func (l *Ledger) apply(height uint64, txs [][]byte, t uint64, errs []error, replay, caught bool) ([32]byte, error) {
	finalize := l.chain.Finalize
	if replay {
		finalize = l.chain.Replay
	}
	before := slices.Clone(l.s.Control().Anchors)
	h, err := finalize(txs, t, errs)
	if err != nil {
		return h, err
	}
	l.height, l.time, l.block, l.before = height, t, height, before
	if caught || l.included == nil {
		return h, nil
	}
	var e op.Envelope
	var scratch []byte
	for i, tx := range txs {
		if errs[i] != nil || e.Decode(tx, &l.lim) != nil || e.Op.Kind.IsRevoke() {
			continue
		}
		var id [32]byte
		id, scratch = e.ID(scratch)
		l.included[opKey{e.Op.Author, e.Op.Counter}] = Included{Height: l.height, Time: t, ID: id}
	}
	return h, nil
}

func (l *Ledger) Block(txs [][]byte, t uint64) ([]error, error) {
	if err := l.writable(); err != nil {
		return nil, err
	}
	errs := make([]error, len(txs))
	h, err := l.apply(l.height+1, txs, t, errs, false, false)
	if err != nil {
		return nil, err
	}
	rec := appendBlock(nil, l.height, t, txs, h, false)
	if err := appendSync(filepath.Join(l.dir, l.log), rec); err != nil {
		l.broken = true
		return errs, ErrBroken
	}
	return errs, nil
}

func (l *Ledger) Follow(txs [][]byte, t uint64, want [32]byte) error {
	if err := l.writable(); err != nil {
		return err
	}
	h, err := l.apply(l.height+1, txs, t, make([]error, len(txs)), true, l.caught)
	if errors.Is(err, fold.ErrUpgrade) {
		return err
	}
	if err != nil {
		l.broken = true
		return err
	}
	if h != want {
		l.broken = true
		return ErrDiverged
	}
	if err := appendSync(filepath.Join(l.dir, l.log), appendBlock(nil, l.height, t, txs, h, l.caught)); err != nil {
		l.broken = true
		return ErrBroken
	}
	return nil
}

func (l *Ledger) ApplyAt(height uint64, txs [][]byte, t uint64) error {
	if err := l.writable(); err != nil {
		return err
	}
	if height <= l.height {
		return ErrHeight
	}
	if t < l.time {
		return fold.ErrTime
	}
	h, err := l.apply(height, txs, t, make([]error, len(txs)), true, l.caught)
	if errors.Is(err, fold.ErrUpgrade) {
		return err
	}
	if err != nil {
		l.broken = true
		return err
	}
	if l.batch {
		l.pending = appendBlock(l.pending, height, t, txs, h, l.caught)
		return nil
	}
	if err := appendSync(filepath.Join(l.dir, l.log), appendBlock(nil, height, t, txs, h, l.caught)); err != nil {
		l.broken = true
		return ErrBroken
	}
	return nil
}

func (l *Ledger) Batch(fn func() error) error {
	l.batch = true
	err := fn()
	l.batch = false
	if len(l.pending) == 0 {
		return err
	}
	serr := appendSync(filepath.Join(l.dir, l.log), l.pending)
	l.pending = l.pending[:0]
	if serr != nil {
		l.broken = true
		return ErrBroken
	}
	return err
}

func (l *Ledger) Tick(height, t uint64) error {
	if err := l.writable(); err != nil {
		return err
	}
	if height <= l.height {
		return ErrHeight
	}
	if t < l.time {
		return fold.ErrTime
	}
	h, err := l.chain.Tick(t)
	if errors.Is(err, fold.ErrUpgrade) {
		return err
	}
	if err != nil {
		l.broken = true
		return err
	}
	l.height, l.time = height, t
	if l.caught {
		return nil
	}
	return replaceFile(filepath.Join(l.dir, checkpointFile), appendCheckpoint(nil, height, t, h), false)
}

func (l *Ledger) writable() error {
	if l.broken {
		return ErrBroken
	}
	if l.catching {
		return ErrCatchUp
	}
	return nil
}

func (l *Ledger) CatchUp() (*Ledger, error) {
	if err := l.writable(); err != nil || l.caught {
		return nil, ErrCatchUp
	}
	path := filepath.Join(l.dir, catchUpFile)
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := writeNew(path, nil); err != nil {
		return nil, err
	}
	c, err := open(l.dir, l.v, false, l.included != nil, l.rules)
	if err != nil {
		os.Remove(path)
		return nil, err
	}
	if c.height != l.height || c.s.AppHash() != l.s.AppHash() {
		os.Remove(path)
		return nil, ErrLog
	}
	c.log, c.caught, c.parent = catchUpFile, true, l
	l.catching = true
	return c, nil
}

func (l *Ledger) Promote(c *Ledger) error {
	if c.parent != l || !c.caught || c.broken {
		return ErrCatchUp
	}
	blocks, err := os.ReadFile(filepath.Join(l.dir, BlocksFile))
	if err != nil {
		return err
	}
	caught, err := os.ReadFile(filepath.Join(l.dir, catchUpFile))
	if err != nil {
		return err
	}
	if len(caught) > 0 && !bytes.HasSuffix(blocks, caught) {
		if err := replaceFile(filepath.Join(l.dir, BlocksFile), append(blocks, caught...), true); err != nil {
			return err
		}
	}
	c.broken, c.caught, c.parent = true, false, nil
	l.s, l.chain, l.height, l.time, l.included, l.lim, l.block, l.before = c.s, c.chain, c.height, c.time, c.included, c.lim, c.block, c.before
	l.catching = false
	os.Remove(filepath.Join(l.dir, catchUpFile))
	replaceFile(filepath.Join(l.dir, checkpointFile), appendCheckpoint(nil, l.height, l.time, l.s.AppHash()), false)
	return nil
}

func (l *Ledger) Discard() error {
	if !l.caught || l.parent == nil {
		return ErrCatchUp
	}
	l.broken, l.parent.catching, l.parent = true, false, nil
	if err := os.Remove(filepath.Join(l.dir, catchUpFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (l *Ledger) State() *state.State { return l.s }

func (l *Ledger) Cut() int { return l.cut }

func (l *Ledger) AnchorsAfter(height uint64) ([]state.Anchor, bool) {
	if height >= l.block {
		return l.s.Control().Anchors, true
	}
	return l.before, height+1 == l.block
}
func (l *Ledger) Chain() *fold.Chain { return l.chain }
func (l *Ledger) Time() uint64       { return l.time }
func (l *Ledger) Height() uint64     { return l.height }
func (l *Ledger) Version() uint64    { return l.s.Version(l.time) }

func (l *Ledger) Included(author op.KeyID, counter uint64) (Included, bool) {
	i, ok := l.included[opKey{author, counter}]
	return i, ok
}

func appendBlock(dst []byte, height, t uint64, txs [][]byte, h [32]byte, caught bool) []byte {
	if caught {
		dst = codec.AppendArray(dst, 5)
	} else {
		dst = codec.AppendArray(dst, 4)
	}
	dst = codec.AppendUint(dst, height)
	dst = codec.AppendUint(dst, t)
	dst = codec.AppendArray(dst, uint64(len(txs)))
	for _, tx := range txs {
		dst = codec.AppendBytes(dst, tx)
	}
	dst = codec.AppendBytes(dst, h[:])
	if caught {
		dst = codec.AppendBool(dst, true)
	}
	return dst
}

func decodeBlock(d *codec.Decoder, prev uint64) (uint64, uint64, [][]byte, [32]byte, bool, error) {
	var h [32]byte
	fields, err := count(d)
	if err != nil {
		return 0, 0, nil, h, false, err
	}
	if fields < 3 || fields > 5 {
		return 0, 0, nil, h, false, ErrLog
	}
	height := prev + 1
	if fields > 3 {
		if height, err = d.Uint(); err != nil {
			return 0, 0, nil, h, false, err
		}
	}
	t, err := d.Uint()
	if err != nil {
		return 0, 0, nil, h, false, err
	}
	n, err := count(d)
	if err != nil {
		return 0, 0, nil, h, false, err
	}
	txs := make([][]byte, n)
	for i := range txs {
		if txs[i], err = d.Bytes(); err != nil {
			return 0, 0, nil, h, false, err
		}
	}
	if err := d.FixedBytes(h[:]); err != nil || fields < 5 {
		return height, t, txs, h, false, err
	}
	caught, err := d.Bool()
	if err == nil && !caught {
		err = ErrLog
	}
	return height, t, txs, h, caught, err
}

func count(d *codec.Decoder) (int, error) {
	n, err := d.Array()
	if errors.Is(err, codec.ErrLength) {
		return 0, codec.ErrShort
	}
	return n, err
}

func appendCheckpoint(dst []byte, height, t uint64, h [32]byte) []byte {
	dst = codec.AppendArray(dst, 3)
	dst = codec.AppendUint(dst, height)
	dst = codec.AppendUint(dst, t)
	return codec.AppendBytes(dst, h[:])
}

func decodeCheckpoint(d *codec.Decoder) (uint64, uint64, [32]byte, error) {
	var h [32]byte
	if err := d.ArrayOf(3); err != nil {
		return 0, 0, h, err
	}
	height, err := d.Uint()
	if err != nil {
		return 0, 0, h, err
	}
	t, err := d.Uint()
	if err != nil {
		return 0, 0, h, err
	}
	if err := d.FixedBytes(h[:]); err != nil {
		return 0, 0, h, err
	}
	return height, t, h, d.Done()
}

func writeNew(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func replaceFile(path string, b []byte, sync bool) error {
	tmp := path + ".tmp"
	if err := os.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if !sync {
		if err := os.WriteFile(tmp, b, 0o600); err != nil {
			return err
		}
		return os.Rename(tmp, path)
	}
	if err := writeNew(tmp, b); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	return osfile.SyncDir(filepath.Dir(path))
}

func appendSync(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func (l *Ledger) Genesis() genesis.Genesis { return l.genesis }

func (l *Ledger) Implements(v uint64) {
	l.rules = v
	l.chain.Implements(v)
}

func (l *Ledger) carry(f *snapshot.FileV2) error {
	var e op.Envelope
	var scratch []byte
	add := func(c snapshot.Entry) {
		if e.Decode(c.Tx, &l.lim) != nil || e.Op.Kind.IsRevoke() {
			return
		}
		var id [32]byte
		id, scratch = e.ID(scratch)
		l.included[opKey{e.Op.Author, e.Op.Counter}] = Included{ID: id, Carried: true}
	}
	for _, c := range f.Control.Ops {
		add(c)
	}
	p := snapshot.DefaultParams()
	var r snapshot.PageReader
	r.Reset(&p, f.Manifest.Bounds())
	for _, page := range f.Pages() {
		if err := r.Open(page); err != nil {
			return err
		}
		for c, ok := r.Next(); ok; c, ok = r.Next() {
			add(c)
		}
		if err := r.Err(); err != nil {
			return err
		}
	}
	return nil
}

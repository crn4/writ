package ledger

import (
	"errors"
	"os"
	"path/filepath"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/snapshot"
	"github.com/crn4/writ/state"
)

const (
	GenesisFile = "genesis.json"
	BlocksFile  = "blocks"
	BaseFile    = "base"
)

var (
	ErrLog      = errors.New("ledger: block log does not replay")
	ErrBroken   = errors.New("ledger: a block was applied but not written; reopen the ledger")
	ErrDiverged = errors.New("ledger: the AppHash after a block differs from the next header")
)

type opKey struct {
	author  op.KeyID
	counter uint64
}

type Included struct {
	Height uint64
	Time   uint64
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
	return writeNew(filepath.Join(dir, GenesisFile), b)
}

func Open(dir string, v fold.Verifier) (*Ledger, error) {
	g, s, height, t, err := startState(dir)
	if err != nil {
		return nil, err
	}
	l := &Ledger{dir: dir, genesis: g, s: s, height: height, time: t, included: map[opKey]Included{}, lim: s.Params().Limits, v: v}
	l.chain = fold.NewChain(s, v, t)
	log, err := os.ReadFile(filepath.Join(dir, BlocksFile))
	if err != nil {
		return nil, err
	}
	d := codec.NewDecoder(log)
	for d.Offset() < len(log) {
		t, txs, want, err := decodeBlock(&d)
		if err != nil {
			return nil, ErrLog
		}
		errs := make([]error, len(txs))
		got, err := l.apply(txs, t, errs, true)
		if err != nil || got != want {
			return nil, ErrLog
		}
	}
	return l, nil
}

func startState(dir string) (genesis.Genesis, *state.State, uint64, uint64, error) {
	b, err := os.ReadFile(filepath.Join(dir, BaseFile))
	if errors.Is(err, os.ErrNotExist) {
		if b, err = os.ReadFile(filepath.Join(dir, GenesisFile)); err != nil {
			return genesis.Genesis{}, nil, 0, 0, err
		}
		g, err := genesis.Parse(b)
		if err != nil {
			return genesis.Genesis{}, nil, 0, 0, err
		}
		s, err := g.State()
		return g, s, 0, g.Time, err
	}
	if err != nil {
		return genesis.Genesis{}, nil, 0, 0, err
	}
	f, err := snapshot.DecodeFile(b)
	if err != nil {
		return genesis.Genesis{}, nil, 0, 0, err
	}
	s, err := f.State()
	if err != nil {
		return genesis.Genesis{}, nil, 0, 0, err
	}
	return genesis.Genesis{}, s, f.Height, f.Time, nil
}

func InitBase(dir string, base *snapshot.File) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := writeNew(filepath.Join(dir, BaseFile), base.Append(nil)); err != nil {
		return err
	}
	return writeNew(filepath.Join(dir, BlocksFile), nil)
}

func (l *Ledger) apply(txs [][]byte, t uint64, errs []error, replay bool) ([32]byte, error) {
	finalize := l.chain.Finalize
	if replay {
		finalize = l.chain.Replay
	}
	h, err := finalize(txs, t, errs)
	if err != nil {
		return h, err
	}
	l.height++
	l.time = t
	var e op.Envelope
	for i, tx := range txs {
		if errs[i] != nil || e.Decode(tx, &l.lim) != nil || e.Op.Kind.IsRevoke() {
			continue
		}
		l.included[opKey{e.Op.Author, e.Op.Counter}] = Included{Height: l.height, Time: t}
	}
	return h, nil
}

func (l *Ledger) Block(txs [][]byte, t uint64) ([]error, error) {
	if l.broken {
		return nil, ErrBroken
	}
	errs := make([]error, len(txs))
	h, err := l.apply(txs, t, errs, false)
	if err != nil {
		return nil, err
	}
	rec := appendBlock(nil, t, txs, h)
	if err := appendSync(filepath.Join(l.dir, BlocksFile), rec); err != nil {
		l.broken = true
		return errs, ErrBroken
	}
	return errs, nil
}

func (l *Ledger) Follow(txs [][]byte, t uint64, want [32]byte) error {
	if l.broken {
		return ErrBroken
	}
	h, err := l.apply(txs, t, make([]error, len(txs)), true)
	if err != nil {
		l.broken = true
		return err
	}
	if h != want {
		l.broken = true
		return ErrDiverged
	}
	if err := appendSync(filepath.Join(l.dir, BlocksFile), appendBlock(nil, t, txs, h)); err != nil {
		l.broken = true
		return ErrBroken
	}
	return nil
}

func (l *Ledger) Apply(txs [][]byte, t uint64) error {
	if l.broken {
		return ErrBroken
	}
	h, err := l.apply(txs, t, make([]error, len(txs)), true)
	if err != nil {
		l.broken = true
		return err
	}
	if err := appendSync(filepath.Join(l.dir, BlocksFile), appendBlock(nil, t, txs, h)); err != nil {
		l.broken = true
		return ErrBroken
	}
	return nil
}

func (l *Ledger) State() *state.State { return l.s }
func (l *Ledger) Chain() *fold.Chain  { return l.chain }
func (l *Ledger) Time() uint64        { return l.time }
func (l *Ledger) Height() uint64      { return l.height }

func (l *Ledger) Included(author op.KeyID, counter uint64) (Included, bool) {
	i, ok := l.included[opKey{author, counter}]
	return i, ok
}

func appendBlock(dst []byte, t uint64, txs [][]byte, h [32]byte) []byte {
	dst = codec.AppendArray(dst, 3)
	dst = codec.AppendUint(dst, t)
	dst = codec.AppendArray(dst, uint64(len(txs)))
	for _, tx := range txs {
		dst = codec.AppendBytes(dst, tx)
	}
	return codec.AppendBytes(dst, h[:])
}

func decodeBlock(d *codec.Decoder) (uint64, [][]byte, [32]byte, error) {
	var h [32]byte
	if err := d.ArrayOf(3); err != nil {
		return 0, nil, h, err
	}
	t, err := d.Uint()
	if err != nil {
		return 0, nil, h, err
	}
	n, err := d.Array()
	if err != nil {
		return 0, nil, h, err
	}
	txs := make([][]byte, n)
	for i := range txs {
		if txs[i], err = d.Bytes(); err != nil {
			return 0, nil, h, err
		}
	}
	return t, txs, h, d.FixedBytes(h[:])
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

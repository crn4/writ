package ledger

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/crn4/writ/draft"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/state"
)

const start = 1_800_000_000

type dev struct {
	t    *testing.T
	dir  string
	root sig.PrivateKey
	l    *Ledger
}

func gen(t *testing.T) sig.PrivateKey {
	t.Helper()
	k, err := sig.GenerateKey(sig.Ed25519, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func pub(k *sig.PrivateKey) op.PubKey {
	p := k.Public()
	o, _ := op.NewPubKey(p.Alg(), p.AppendBytes(nil))
	return o
}

func newDev(t *testing.T) *dev {
	d := &dev{t: t, dir: filepath.Join(t.TempDir(), "dev"), root: gen(t)}
	anchor := gen(t)
	g := &genesis.Genesis{ChainID: "writ-dev", Time: start, Params: params.Default(), Threshold: 1,
		RootKeys: []genesis.Key{genesis.KeyOf(pub(&d.root))},
		Anchors:  []genesis.Anchor{{Validator: "0100000000000000000000000000000000000000000000000000000000000000", Freshness: genesis.KeyOf(pub(&anchor))}}}
	if err := Init(d.dir, g); err != nil {
		t.Fatal(err)
	}
	d.reopen()
	return d
}

func (d *dev) reopen() {
	d.t.Helper()
	l, err := OpenTracked(d.dir, fold.Ed25519P256{})
	if err != nil {
		d.t.Fatal(err)
	}
	d.l = l
}

func area(t *testing.T) op.Path {
	p, err := op.NewPath("t1")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func (d *dev) grant(subject *sig.PrivateKey, counter uint64) []byte {
	d.t.Helper()
	a, _ := op.NewArea(op.AreaItem{Path: area(d.t), Subtree: true})
	c, _ := op.NewCaps(op.Cap{Action: op.ActEnroll, Area: a})
	o := op.Op{ChainID: []byte("writ-dev"), Counter: counter, NotAfter: d.l.Time() + params.Day, Kind: op.KindGrant}
	o.Body.Grant = op.Grant{Subject: pub(subject), Label: []byte("admin"), Caps: c, NodeLimit: 2, DeviceLimit: 2,
		FactLimit: 20, Term: start + 30*params.Day}
	lim := d.l.State().Params().Limits
	dr, err := draft.New(&o, op.KeyID{}, &lim)
	if err != nil {
		d.t.Fatal(err)
	}
	if err := dr.SignRoot(&d.root, 0, 1, rand.Reader); err != nil {
		d.t.Fatal(err)
	}
	if _, err := dr.Sign(subject, rand.Reader); err != nil {
		d.t.Fatal(err)
	}
	enc, err := dr.AppendEnvelope(nil, 1)
	if err != nil {
		d.t.Fatal(err)
	}
	return enc
}

func (d *dev) enroll(author, node *sig.PrivateKey, counter uint64) []byte {
	d.t.Helper()
	paths, _ := op.NewPaths()
	o := op.Op{ChainID: []byte("writ-dev"), Author: pub(author).ID(), HasEra: true, Era: op.EraRef{Counter: 1},
		Counter: counter, NotAfter: d.l.Time() + params.Day, Kind: op.KindEnroll}
	o.Body.Enroll = op.Enroll{Node: pub(node), WireGuard: [32]byte{9}, Owner: op.Owner{Area: area(d.t)}, Name: []byte("n1"), Tags: paths}
	lim := d.l.State().Params().Limits
	dr, err := draft.New(&o, op.KeyID{}, &lim)
	if err != nil {
		d.t.Fatal(err)
	}
	for _, k := range []*sig.PrivateKey{author, node} {
		if _, err := dr.Sign(k, rand.Reader); err != nil {
			d.t.Fatal(err)
		}
	}
	enc, err := dr.AppendEnvelope(nil, 1)
	if err != nil {
		d.t.Fatal(err)
	}
	return enc
}

func (d *dev) revoke() []byte {
	d.t.Helper()
	o := op.Op{ChainID: []byte("writ-dev"), NotAfter: d.l.Time() + params.Day, Kind: op.KindRevokeEra}
	o.Body.RevokeEra = op.RevokeEra{Era: op.EraRef{Counter: 1}}
	lim := d.l.State().Params().Limits
	dr, err := draft.New(&o, op.KeyID{}, &lim)
	if err != nil {
		d.t.Fatal(err)
	}
	if err := dr.SignRoot(&d.root, 0, 1, rand.Reader); err != nil {
		d.t.Fatal(err)
	}
	enc, err := dr.AppendEnvelope(nil, 1)
	if err != nil {
		d.t.Fatal(err)
	}
	return enc
}

func (d *dev) block(t uint64, txs ...[]byte) {
	d.t.Helper()
	errs, err := d.l.Block(txs, t)
	if err != nil {
		d.t.Fatal(err)
	}
	for i, e := range errs {
		if e != nil {
			d.t.Fatalf("operation %d: %v", i, e)
		}
	}
}

func TestReplay(t *testing.T) {
	d := newDev(t)
	admin, node := gen(t), gen(t)
	d.block(start+10, d.grant(&admin, 1))
	d.block(start+20, d.enroll(&admin, &node, 1))
	h := d.l.State().AppHash()
	d.reopen()
	if d.l.State().AppHash() != h || d.l.Height() != 2 || d.l.Time() != start+20 {
		t.Fatal("reopened ledger differs")
	}
	if in, ok := d.l.Included(pub(&admin).ID(), 1); !ok || in.Height != 2 || in.Time != start+20 {
		t.Fatalf("enroll inclusion: %+v %v", in, ok)
	}
	if in, ok := d.l.Included(op.KeyID{}, 1); !ok || in.Time != start+10 {
		t.Fatalf("root grant inclusion: %+v %v", in, ok)
	}
	if _, err := d.l.Block(nil, start+19); err != fold.ErrTime {
		t.Fatalf("block from the past: %v", err)
	}
	d.reopen()
	if d.l.Height() != 2 {
		t.Fatal("a refused block was written")
	}
}

func TestTamperedLogIsRejected(t *testing.T) {
	d := newDev(t)
	admin := gen(t)
	d.block(start+10, d.grant(&admin, 1))
	d.block(start + 20)
	d.block(start + 30)
	path := filepath.Join(d.dir, BlocksFile)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	first := len(appendBlock(nil, 1, start+10, [][]byte{d.grant(&admin, 1)}, [32]byte{}, false))
	empty := len(appendBlock(nil, 2, start+20, nil, [32]byte{}, false))
	inflated := func(at int, v byte) []byte {
		out := append([]byte(nil), b...)
		out[at] = v
		return out
	}
	wrongHash := append(append([]byte(nil), b[:len(b)-34]...), 0x58, 31)
	wrongHash = append(wrongHash, b[len(b)-32:len(b)-1]...)
	wrongHash[len(wrongHash)-1] |= 1
	for _, bad := range [][]byte{
		append(append([]byte(nil), b[:len(b)-1]...), b[len(b)-1]^0x80|1),
		append(append([]byte(nil), b[:first-1]...), append([]byte{b[first-1] ^ 1}, b[first:]...)...),
		append(append([]byte(nil), b[:first]...), 0x00, 0x01),
		append(append([]byte(nil), b...), 0xff),
		wrongHash,
		inflated(first+empty-33, 0xa0),
		inflated(first+empty-35, 0x98),
	} {
		if err := os.WriteFile(path, bad, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenTracked(d.dir, fold.Ed25519P256{}); err != ErrLog {
			t.Fatalf("got %v, want %v", err, ErrLog)
		}
	}
}

func TestTornTailIsCut(t *testing.T) {
	d := newDev(t)
	admin := gen(t)
	d.block(start+10, d.grant(&admin, 1))
	h1 := d.l.State().AppHash()
	d.block(start + 20)
	path := filepath.Join(d.dir, BlocksFile)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	second := len(appendBlock(nil, 2, start+20, nil, [32]byte{}, false))
	first := len(b) - second
	for _, c := range []struct {
		name   string
		log    []byte
		height uint64
		size   int
	}{
		{"whole", b, 2, len(b)},
		{"zeros after the last record", append(append([]byte(nil), b...), make([]byte, 40)...), 2, len(b)},
		{"zeros in place of the last record", append(append([]byte(nil), b[:first]...), make([]byte, second)...), 1, first},
		{"an array head with nothing behind", append(append([]byte(nil), b...), 0x84), 2, len(b)},
	} {
		if err := os.WriteFile(path, c.log, 0o600); err != nil {
			t.Fatal(err)
		}
		d.reopen()
		if got, _ := os.ReadFile(path); d.l.Height() != c.height || len(got) != c.size {
			t.Fatalf("%s: height %d, %d bytes, want %d and %d", c.name, d.l.Height(), len(got), c.height, c.size)
		}
	}
	for cut := first; cut < len(b); cut++ {
		for _, zeros := range []int{0, len(b) - cut, len(b) - cut + 100} {
			if zeros >= len(b)-cut && !slices.ContainsFunc(b[cut:], func(x byte) bool { return x != 0 }) {
				continue
			}
			if err := os.WriteFile(path, append(append([]byte(nil), b[:cut]...), make([]byte, zeros)...), 0o600); err != nil {
				t.Fatal(err)
			}
			d.reopen()
			if got, _ := os.ReadFile(path); d.l.Height() != 1 || d.l.State().AppHash() != h1 || len(got) != first || d.l.Cut() != cut-first+zeros {
				t.Fatalf("cut at %d with %d zeros: height %d, %d bytes, %d cut", cut, zeros, d.l.Height(), len(got), d.l.Cut())
			}
		}
	}
	for cut := range first {
		if err := os.WriteFile(path, b[:cut], 0o600); err != nil {
			t.Fatal(err)
		}
		d.reopen()
		if got, _ := os.ReadFile(path); d.l.Height() != 0 || len(got) != 0 {
			t.Fatalf("the first record cut at %d: height %d, %d bytes", cut, d.l.Height(), len(got))
		}
	}
	if err := os.WriteFile(path, b[:len(b)-5], 0o600); err != nil {
		t.Fatal(err)
	}
	d.reopen()
	if d.l.Cut() != second-5 {
		t.Fatalf("%d bytes cut, want %d", d.l.Cut(), second-5)
	}
	d.block(start + 30)
	d.reopen()
	if d.l.Height() != 2 || d.l.Time() != start+30 || d.l.Cut() != 0 {
		t.Fatalf("a block after the cut: height %d, time %d", d.l.Height(), d.l.Time())
	}
}

func TestOrphans(t *testing.T) {
	d := newDev(t)
	admin, node := gen(t), gen(t)
	d.block(start+10, d.grant(&admin, 1))
	d.block(start+20, d.enroll(&admin, &node, 1))
	if len(d.l.Orphans()) != 0 {
		t.Fatal("orphans before the revoke")
	}
	if after := d.l.OrphansAfter([][]byte{d.revoke()}); len(after) != 1 || after[0].OrphanAt != d.l.Time()+1 {
		t.Fatalf("orphans after a queued revoke: %+v", after)
	}
	if len(d.l.Orphans()) != 0 {
		t.Fatal("the speculative revoke leaked into the ledger")
	}
	d.block(start+30, d.revoke())
	d.block(start + 40)
	got := d.l.Orphans()
	window := d.l.State().Params().OrphanWindow
	if len(got) != 1 {
		t.Fatalf("%d orphans, want the node", len(got))
	}
	o := got[0]
	if o.Era || o.Kind != state.FactNode || o.Author != pub(&admin).ID() || o.Counter != 1 || string(o.Subject) != "admin" ||
		!o.Known || o.Introduced.Time != start+20 || o.OrphanAt != start+30 || o.RemovedAt != start+30+window || o.Node != pub(&node).ID() {
		t.Fatalf("orphan: %+v", o)
	}
}

func TestIndexSkipsRevokesAndRejected(t *testing.T) {
	d := newDev(t)
	admin, node := gen(t), gen(t)
	d.block(start+10, d.grant(&admin, 1))
	errs, err := d.l.Block([][]byte{d.enroll(&admin, &node, 2)}, start+20)
	if err != nil || errs[0] == nil {
		t.Fatalf("a wrong counter must be rejected: %v %v", errs, err)
	}
	if _, ok := d.l.Included(pub(&admin).ID(), 2); ok {
		t.Fatal("a rejected operation was indexed")
	}
	d.block(start+30, d.revoke())
	if _, ok := d.l.Included(op.KeyID{}, 0); ok {
		t.Fatal("a revoke was indexed")
	}
}

func TestBrokenLedgerStops(t *testing.T) {
	d := newDev(t)
	path := filepath.Join(d.dir, BlocksFile)
	if err := os.Chmod(path, 0o400); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(path, 0o600)
	if _, err := d.l.Block(nil, start+1); err != ErrBroken {
		t.Fatalf("unwritable log: %v", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := d.l.Block(nil, start+2); err != ErrBroken {
		t.Fatalf("a broken ledger accepted another block: %v", err)
	}
}

func TestFollow(t *testing.T) {
	src := newDev(t)
	admin := gen(t)
	g := src.l.Genesis()
	dir := filepath.Join(t.TempDir(), "chain")
	if err := Init(dir, &g); err != nil {
		t.Fatal(err)
	}
	l, err := OpenTracked(dir, fold.Ed25519P256{})
	if err != nil {
		t.Fatal(err)
	}
	tx := src.grant(&admin, 1)
	src.block(start+10, tx)
	want := src.l.State().AppHash()
	var other [32]byte
	other[0] = 1
	if err := l.Follow([][]byte{tx}, start+10, other); err != ErrDiverged {
		t.Fatalf("a wrong AppHash: %v", err)
	}
	if err := l.Follow(nil, start+20, want); err != ErrBroken {
		t.Fatalf("after a divergence: %v", err)
	}
	if l, err = OpenTracked(dir, fold.Ed25519P256{}); err != nil || l.Height() != 0 {
		t.Fatalf("a diverged block was kept: %v", err)
	}
	if err := l.Follow([][]byte{tx}, start+10, want); err != nil {
		t.Fatal(err)
	}
	if l, err = OpenTracked(dir, fold.Ed25519P256{}); err != nil || l.Height() != 1 || l.State().AppHash() != want {
		t.Fatalf("reopen: %v", err)
	}
}

func TestInitWritesNoPartialGenesis(t *testing.T) {
	src := newDev(t)
	g := src.l.Genesis()
	held := filepath.Join(t.TempDir(), "held")
	if err := os.MkdirAll(held, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(held, BlocksFile), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Init(held, &g); err == nil {
		t.Fatal("a ledger set up over an existing blocks file")
	}
	if _, err := os.Lstat(filepath.Join(held, GenesisFile)); !os.IsNotExist(err) {
		t.Fatalf("a genesis before the blocks file: %v", err)
	}
	dir := filepath.Join(t.TempDir(), "chain")
	if err := os.MkdirAll(filepath.Join(dir, GenesisFile+".tmp", "held"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Init(dir, &g); err == nil {
		t.Fatal("the genesis was written while its temporary file could not be")
	}
	if _, err := os.Lstat(filepath.Join(dir, GenesisFile)); !os.IsNotExist(err) {
		t.Fatalf("a genesis file after a failed write: %v", err)
	}
	if _, err := Open(dir, fold.Ed25519P256{}); !os.IsNotExist(err) {
		t.Fatalf("a ledger without its genesis opens with %v", err)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := Init(dir, &g); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(dir, GenesisFile+".tmp")); !os.IsNotExist(err) {
		t.Fatalf("the temporary genesis is left: %v", err)
	}
	l, err := Open(dir, fold.Ed25519P256{})
	if err != nil {
		t.Fatal(err)
	}
	if l.Genesis().ChainID != g.ChainID {
		t.Fatalf("genesis %q", l.Genesis().ChainID)
	}
}

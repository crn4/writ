package ledger

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

	"github.com/crn4/writ/draft"
	"github.com/crn4/writ/fold"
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
	g := &Genesis{ChainID: "writ-dev", Time: start, Params: params.Default(), Threshold: 1,
		RootKeys: []Key{KeyOf(pub(&d.root))},
		Anchors:  []Anchor{{Validator: "0100000000000000000000000000000000000000000000000000000000000000", Freshness: KeyOf(pub(&anchor))}}}
	if err := Init(d.dir, g); err != nil {
		t.Fatal(err)
	}
	d.reopen()
	return d
}

func (d *dev) reopen() {
	d.t.Helper()
	l, err := Open(d.dir, fold.Ed25519P256{})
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
	guards, _ := op.NewSubjects()
	o := op.Op{ChainID: []byte("writ-dev"), Counter: counter, NotAfter: d.l.Time() + params.Day, Kind: op.KindGrant}
	o.Body.Grant = op.Grant{Subject: pub(subject), Label: []byte("admin"), Caps: c, NodeLimit: 2, DeviceLimit: 2,
		FactLimit: 20, Term: start + 30*params.Day, Guards: guards}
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
	path := filepath.Join(d.dir, BlocksFile)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{
		append(append([]byte(nil), b[:len(b)-1]...), b[len(b)-1]^1),
		b[:len(b)-1],
		append(append([]byte(nil), b...), 0x83),
	} {
		if err := os.WriteFile(path, bad, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(d.dir, fold.Ed25519P256{}); err != ErrLog {
			t.Fatalf("got %v, want %v", err, ErrLog)
		}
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

func TestGenesisRejects(t *testing.T) {
	for _, body := range []string{
		`{"chain_id": "x", "time": 1, "unknown": 1}`,
		`{"chain_id": "x", "time": 1} {}`,
		`not json`,
	} {
		if _, err := ParseGenesis([]byte(body)); err != ErrGenesis {
			t.Fatalf("%s: got %v", body, err)
		}
	}
	root := gen(t)
	good := KeyOf(pub(&root))
	for _, g := range []Genesis{
		{ChainID: "x", Time: 0, Params: params.Default(), Threshold: 1, RootKeys: []Key{good}},
		{ChainID: "x", Time: 1, Params: params.Default(), Threshold: 1, RootKeys: []Key{{Alg: "rsa", Public: good.Public}}},
		{ChainID: "x", Time: 1, Params: params.Default(), Threshold: 1, RootKeys: []Key{{Alg: "ed25519", Public: "zz"}}},
		{ChainID: "x", Time: 1, Params: params.Default(), Threshold: 1, RootKeys: []Key{{Alg: "ed25519", Public: "0100000000000000000000000000000000000000000000000000000000000000"}}},
		{ChainID: "x", Time: 1, Params: params.Default(), Threshold: 2, RootKeys: []Key{good}},
	} {
		if _, err := g.State(); err == nil {
			t.Fatalf("%+v: accepted", g)
		}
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

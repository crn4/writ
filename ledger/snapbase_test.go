package ledger

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/crn4/writ/draft"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/regen"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/snapshot"
	"github.com/crn4/writ/state"
)

type entries []snapshot.Entry

func (e entries) Ops(yield func(snapshot.Entry) bool) error {
	for _, x := range e {
		if !yield(x) {
			return nil
		}
	}
	return nil
}

type chainBlock struct {
	height, time uint64
	txs          [][]byte
}

type history struct {
	d      *dev
	blocks []chainBlock
}

func newHistory(t *testing.T) *history {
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
	return &history{d: d}
}

func (h *history) add(t uint64, txs ...[]byte) {
	h.d.block(t, txs...)
	h.blocks = append(h.blocks, chainBlock{h.d.l.Height(), t, txs})
}

func (h *history) anchorSet(counter uint64) []byte {
	var gone op.ValidatorKey
	copy(gone[:], bytes.Repeat([]byte{1}, 32))
	return h.anchorChange(counter, []op.ValidatorKey{gone}, nil)
}

func (h *history) anchorChange(counter uint64, remove []op.ValidatorKey, add []op.Anchor, cosigners ...*sig.PrivateKey) []byte {
	h.d.t.Helper()
	rm, err := op.NewValidators(remove...)
	if err != nil {
		h.d.t.Fatal(err)
	}
	ad, err := op.NewAnchors(add...)
	if err != nil {
		h.d.t.Fatal(err)
	}
	o := op.Op{ChainID: []byte("writ-dev"), Counter: counter, NotAfter: h.d.l.Time() + params.Day, Kind: op.KindAnchorSet}
	o.Body.AnchorSet = op.AnchorSet{Remove: rm, Add: ad}
	lim := h.d.l.State().Params().Limits
	dr, err := draft.New(&o, op.KeyID{}, &lim)
	if err != nil {
		h.d.t.Fatal(err)
	}
	if err := dr.SignRoot(&h.d.root, 0, 1, rand.Reader); err != nil {
		h.d.t.Fatal(err)
	}
	for _, k := range cosigners {
		if _, err := dr.Sign(k, rand.Reader); err != nil {
			h.d.t.Fatal(err)
		}
	}
	enc, err := dr.AppendEnvelope(nil, 1)
	if err != nil {
		h.d.t.Fatal(err)
	}
	return enc
}

func (h *history) snapshot() []byte {
	t := h.d.t
	t.Helper()
	l := h.d.l
	set, ok := l.AnchorsAfter(l.Height() - 1)
	if !ok {
		t.Fatal("no anchor set before the head")
	}
	prev, err := snapshot.AnchorsOf(l.State(), set)
	if err != nil {
		t.Fatal(err)
	}
	g := l.Genesis()
	canon, err := genesis.Marshal(&g)
	if err != nil {
		t.Fatal(err)
	}
	var src entries
	for _, b := range h.blocks {
		for _, tx := range b.txs {
			src = append(src, snapshot.Entry{Height: b.height, Time: b.time, Tx: tx})
		}
	}
	p := snapshot.DefaultParams()
	var bl snapshot.Builder
	f, err := bl.Build(&snapshot.Input{State: l.State(), Height: l.Height(), Time: l.Time(), AnchorsPrev: prev, Genesis: canon, Source: src}, &p)
	if err != nil {
		t.Fatal(err)
	}
	b := f.Append(nil)
	if _, err := snapshot.Verify(b, &snapshot.Trust{OriginGenesis: sha256.Sum256(canon), ChainID: []byte(g.ChainID), Height: l.Height(), Time: l.Time(),
		AppHash: l.State().AppHash(), HasAppHash: true}, &p); err != nil {
		t.Fatalf("the fixture fails the client check: %v", err)
	}
	return b
}

type anchorView struct {
	validator op.ValidatorKey
	key       op.KeyID
	endpoint  op.Endpoint
	since     uint64
}

func anchorViews(l *Ledger, set []state.Anchor) []anchorView {
	out := make([]anchorView, len(set))
	for i, a := range set {
		out[i] = anchorView{a.Validator, l.State().Key(a.Freshness).ID, a.Endpoint, a.Since}
	}
	slices.SortFunc(out, func(p, q anchorView) int { return bytes.Compare(p.validator[:], q.validator[:]) })
	return out
}

func sameAnchors(t *testing.T, a, b *Ledger, after uint64) {
	t.Helper()
	x, okx := a.AnchorsAfter(after)
	y, oky := b.AnchorsAfter(after)
	if vx, vy := anchorViews(a, x), anchorViews(b, y); okx != oky || !slices.Equal(vx, vy) {
		t.Fatalf("anchors after %d: %+v %v and %+v %v", after, vx, okx, vy, oky)
	}
}

func TestSnapshotBaseKeepsTheEndpointsOfTheSetBeforeIt(t *testing.T) {
	h := newHistory(t)
	T := uint64(start + 100)
	kc, ka, kb := gen(t), gen(t), gen(t)
	at := func(last byte) op.Endpoint {
		return op.Endpoint{Addr: op.Address{Addr: [16]byte{203, 0, 113, last}, Size: 4}, Port: 26662, P2PPort: 26656, NodeID: [20]byte{last, 19: last}}
	}
	c := op.Anchor{Validator: op.ValidatorKey{0xa0}, Freshness: pub(&kc)}
	a := op.Anchor{Validator: op.ValidatorKey{0xa1}, Freshness: pub(&ka), HasEndpoint: true, Endpoint: at(7)}
	b := op.Anchor{Validator: op.ValidatorKey{0xa2}, Freshness: pub(&kb), HasEndpoint: true, Endpoint: at(8)}
	h.add(start+10, h.d.upgrade(1, T))
	h.add(start+20, h.anchorChange(2, nil, []op.Anchor{c}, &kc))
	h.add(T)
	h.add(T+10, h.anchorChange(3, nil, []op.Anchor{a}, &ka))
	h.add(T+20, h.anchorChange(4, nil, []op.Anchor{b}, &kb))
	h.add(T+30, h.anchorChange(5, []op.ValidatorKey{a.Validator}, nil))
	base := h.snapshot()
	top := h.d.l.Height()
	dir := filepath.Join(t.TempDir(), "ledger")
	if err := InitSnapshot(dir, base); err != nil {
		t.Fatal(err)
	}
	l, err := OpenTracked(dir, fold.Ed25519P256{})
	if err != nil {
		t.Fatal(err)
	}
	sameAnchors(t, l, h.d.l, top-1)
	sameAnchors(t, l, h.d.l, top)
	set, _ := l.AnchorsAfter(top - 1)
	want := map[op.ValidatorKey]anchorView{c.Validator: {c.Validator, c.Freshness.ID(), op.Endpoint{}, 0},
		a.Validator: {a.Validator, a.Freshness.ID(), a.Endpoint, T + 10}, b.Validator: {b.Validator, b.Freshness.ID(), b.Endpoint, T + 20}}
	for _, v := range anchorViews(l, set) {
		if w, ok := want[v.validator]; ok && v != w {
			t.Fatalf("anchor %x before the base: %+v, want %+v", v.validator[:1], v, w)
		}
		delete(want, v.validator)
	}
	if len(want) != 0 || len(set) != 7 {
		t.Fatalf("the set before the base: %d anchors, missing %d", len(set), len(want))
	}
}

func TestSnapshotBase(t *testing.T) {
	h := newHistory(t)
	admin, node := gen(t), gen(t)
	h.add(start+10, h.d.grant(&admin, 1))
	h.add(start+20, h.d.enroll(&admin, &node, 1))
	h.add(start+30, h.anchorSet(2))
	base := h.snapshot()
	at := h.d.l.Height()
	full := filepath.Join(t.TempDir(), "full")
	fg := h.d.l.Genesis()
	if err := Init(full, &fg); err != nil {
		t.Fatal(err)
	}
	ref := reopened(t, full)
	for _, b := range h.blocks {
		if err := ref.ApplyAt(b.height, b.txs, b.time); err != nil {
			t.Fatal(err)
		}
	}
	h.add(start+40, h.d.revoke())
	h.add(start + 50)
	dir := filepath.Join(t.TempDir(), "ledger")
	if err := InitSnapshot(dir, base); err != nil {
		t.Fatal(err)
	}
	l := reopened(t, dir)
	g, want := l.Genesis(), h.d.l.Genesis()
	gb, _ := genesis.Marshal(&g)
	wb, _ := genesis.Marshal(&want)
	if l.Height() != at || l.Time() != start+30 || !bytes.Equal(gb, wb) {
		t.Fatalf("base: height %d time %d genesis %v", l.Height(), l.Time(), bytes.Equal(gb, wb))
	}
	for after, n := range map[uint64]int{at - 2: -1, at - 1: 4, at: 3} {
		got, ok := l.AnchorsAfter(after)
		if !ok && n != -1 || ok && len(got) != n {
			t.Fatalf("anchors after %d: %d %v, want %d", after, len(got), ok, n)
		}
	}
	sameAnchors(t, l, ref, at-1)
	sameAnchors(t, l, ref, at)
	for _, b := range h.blocks {
		if b.height <= at {
			continue
		}
		if err := l.ApplyAt(b.height, b.txs, b.time); err != nil {
			t.Fatalf("block %d after the base: %v", b.height, err)
		}
	}
	if l.State().AppHash() != h.d.l.State().AppHash() || l.Height() != h.d.l.Height() || l.Time() != h.d.l.Time() {
		t.Fatal("the base and the tail differ from the full history")
	}
	again := reopened(t, dir)
	if again.State().AppHash() != h.d.l.State().AppHash() || again.Height() != h.d.l.Height() {
		t.Fatal("a warm reopen differs")
	}
	if _, ok := again.AnchorsAfter(at - 1); ok {
		t.Fatal("the set before the base is still given after blocks above it")
	}
}

func TestSnapshotBaseRefused(t *testing.T) {
	h := newHistory(t)
	admin := gen(t)
	h.add(start+10, h.d.grant(&admin, 1))
	h.add(start + 20)
	base := h.snapshot()
	flip := func(i int) []byte {
		b := bytes.Clone(base)
		b[i] ^= 1
		return b
	}
	for _, c := range []struct {
		name string
		b    []byte
	}{
		{"empty", nil},
		{"cut", base[:len(base)-1]},
		{"trailing", append(bytes.Clone(base), 0)},
		{"a byte of the last part", flip(len(base) - 2)},
		{"a byte in the middle", flip(len(base) / 2)},
	} {
		dir := filepath.Join(t.TempDir(), "ledger")
		if err := InitSnapshot(dir, c.b); err == nil {
			t.Errorf("%s: accepted", c.name)
		}
		if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: a refused snapshot left a directory", c.name)
		}
	}
	dir := filepath.Join(t.TempDir(), "ledger")
	if err := InitSnapshot(dir, base); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, SnapshotFile), flip(len(base)/2), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, fold.Ed25519P256{}); err == nil {
		t.Fatal("a damaged base opened")
	}
	if err := os.WriteFile(filepath.Join(dir, SnapshotFile), base, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, BaseFile), []byte{0}, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, fold.Ed25519P256{}); !errors.Is(err, ErrSnapshot) {
		t.Fatalf("two bases: %v", err)
	}
	if err := InitSnapshot(dir, base); err == nil {
		t.Fatal("a second base over an existing ledger")
	}
}

func TestSnapshotBaseGenesis(t *testing.T) {
	h := newHistory(t)
	admin := gen(t)
	h.add(start+10, h.d.grant(&admin, 1))
	base := h.snapshot()
	dir := filepath.Join(t.TempDir(), "ledger")
	if err := InitSnapshot(dir, base); err != nil {
		t.Fatal(err)
	}
	own := h.d.l.Genesis()
	want, _ := genesis.Marshal(&own)
	lg := reopened(t, dir).Genesis()
	got, _ := genesis.Marshal(&lg)
	file, err := os.ReadFile(filepath.Join(dir, GenesisFile))
	if err != nil || !bytes.Equal(got, want) || !bytes.Equal(file, want) {
		t.Fatalf("the genesis of the base: %v %v %v", err, bytes.Equal(got, want), bytes.Equal(file, want))
	}
	other := newHistory(t)
	og := other.d.l.Genesis()
	ob, _ := genesis.Marshal(&og)
	for _, c := range []struct {
		name string
		b    []byte
	}{{"another genesis", ob}, {"a non-canonical copy", append([]byte(" "), want...)}} {
		if err := os.WriteFile(filepath.Join(dir, GenesisFile), c.b, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(dir, fold.Ed25519P256{}); !errors.Is(err, ErrSnapshot) {
			t.Fatalf("%s beside the base: %v", c.name, err)
		}
	}
	if err := os.Remove(filepath.Join(dir, GenesisFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, fold.Ed25519P256{}); err == nil {
		t.Fatal("a base without its genesis opened")
	}
}

func TestSnapshotOverAGenesisLedger(t *testing.T) {
	h := newHistory(t)
	admin := gen(t)
	h.add(start+10, h.d.grant(&admin, 1))
	h.add(start + 20)
	base := h.snapshot()
	g := h.d.l.Genesis()
	for _, blocks := range []int{0, 1} {
		dir := filepath.Join(t.TempDir(), "ledger")
		if err := Init(dir, &g); err != nil {
			t.Fatal(err)
		}
		l := reopened(t, dir)
		for _, b := range h.blocks[:blocks] {
			if err := l.ApplyAt(b.height, b.txs, b.time); err != nil {
				t.Fatal(err)
			}
		}
		height, hash := l.Height(), l.State().AppHash()
		if err := InitSnapshot(dir, base); err == nil {
			t.Fatalf("%d blocks: a base over a ledger", blocks)
		}
		if _, err := os.Stat(filepath.Join(dir, SnapshotFile)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%d blocks: the refused base left its file", blocks)
		}
		if again := reopened(t, dir); again.Height() != height || again.State().AppHash() != hash {
			t.Fatalf("%d blocks: the ledger changed", blocks)
		}
	}
}

func TestSnapshotBaseCatchUpTornAndTick(t *testing.T) {
	h := newHistory(t)
	admin, node := gen(t), gen(t)
	h.add(start+10, h.d.grant(&admin, 1))
	base := h.snapshot()
	at := h.d.l.Height()
	h.add(start+20, h.d.enroll(&admin, &node, 1))
	h.add(start+30, h.d.revoke())
	dir := filepath.Join(t.TempDir(), "ledger")
	if err := InitSnapshot(dir, base); err != nil {
		t.Fatal(err)
	}
	l := reopened(t, dir)
	c, err := l.CatchUp()
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range h.blocks[at:] {
		if err := c.ApplyAt(b.height, b.txs, b.time); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Promote(c); err != nil {
		t.Fatal(err)
	}
	if l.State().AppHash() != h.d.l.State().AppHash() || l.Height() != h.d.l.Height() {
		t.Fatal("a promoted catch-up on a base differs from the full history")
	}
	if err := l.Tick(at+5, start+60); err != nil {
		t.Fatal(err)
	}
	if again := reopened(t, dir); again.Height() != at+5 || again.Time() != start+60 || again.State().AppHash() != h.d.l.State().AppHash() {
		t.Fatalf("after a tick: height %d time %d", again.Height(), again.Time())
	}
	path := filepath.Join(dir, BlocksFile)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b[:len(b)-3], 0o600); err != nil {
		t.Fatal(err)
	}
	torn := reopened(t, dir)
	if torn.Cut() == 0 || torn.Height() <= at || torn.Height() >= h.d.l.Height() {
		t.Fatalf("a torn tail on a base: cut %d height %d", torn.Cut(), torn.Height())
	}
}

func TestInstall(t *testing.T) {
	h := newHistory(t)
	admin := gen(t)
	h.add(start+10, h.d.grant(&admin, 1))
	base := h.snapshot()
	root := t.TempDir()
	staging, final := filepath.Join(root, "ledger.new"), filepath.Join(root, "ledger")
	if err := InitSnapshot(staging, base); err != nil {
		t.Fatal(err)
	}
	if err := Install(staging, final); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(staging); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the staging directory is still there")
	}
	if l := reopened(t, final); l.Height() != h.d.l.Height() {
		t.Fatalf("installed at %d", l.Height())
	}
	if err := InitSnapshot(staging, base); err != nil {
		t.Fatal(err)
	}
	if err := Install(staging, final); !errors.Is(err, ErrExists) {
		t.Fatalf("over an existing ledger: %v", err)
	}
	if l := reopened(t, final); l.Height() != h.d.l.Height() {
		t.Fatal("the existing ledger changed")
	}
	if err := Install(filepath.Join(root, "missing"), filepath.Join(root, "other")); err == nil {
		t.Fatal("installed a missing directory")
	}
}

func reseal(t *testing.T, b []byte, edit func(h *snapshot.Head, c *snapshot.Control)) ([]byte, error) {
	t.Helper()
	p := snapshot.DefaultParams()
	f, err := snapshot.DecodeFileV2(b, &p)
	if err != nil {
		t.Fatal(err)
	}
	head, c := f.Manifest.Head, f.Control
	edit(&head, &c)
	g, err := snapshot.NewFileV2(head, f.Meta, f.Chunks(), c, f.Pages(), &p)
	if err != nil {
		return nil, err
	}
	return g.Append(nil), nil
}

func TestSnapshotBaseChecks(t *testing.T) {
	h := newHistory(t)
	admin := gen(t)
	h.add(start+10, h.d.grant(&admin, 1))
	h.add(start + 20)
	base := h.snapshot()
	if again, err := reseal(t, base, func(*snapshot.Head, *snapshot.Control) {}); err != nil || !bytes.Equal(again, base) {
		t.Fatalf("an unchanged reseal differs: %v", err)
	}
	stranger := gen(t)
	other, _ := op.NewAnchors(op.Anchor{Validator: op.ValidatorKey{7}, Freshness: pub(&stranger)})
	otherChain := func(_ *snapshot.Head, c *snapshot.Control) {
		g, err := genesis.Parse(c.Genesis)
		if err != nil {
			t.Fatal(err)
		}
		g.ChainID = "writ-other"
		if c.Genesis, err = genesis.Marshal(&g); err != nil {
			t.Fatal(err)
		}
		c.GenesisHash = sha256.Sum256(c.Genesis)
	}
	for _, c := range []struct {
		name      string
		encodable bool
		edit      func(h *snapshot.Head, c *snapshot.Control)
		want      error
	}{
		{"another AppHash", false, func(h *snapshot.Head, _ *snapshot.Control) { h.AppHash[0] ^= 1 }, nil},
		{"height 0", false, func(h *snapshot.Head, _ *snapshot.Control) { h.Height = 0 }, nil},
		{"a genesis hash not of its genesis", false, func(_ *snapshot.Head, c *snapshot.Control) { c.GenesisHash[0] ^= 1 }, nil},
		{"after a Regenesis", true, func(h *snapshot.Head, c *snapshot.Control) {
			h.Regenesis = 1
			c.Regenesis = []snapshot.RegenEntry{{Height: 1, Record: &regen.Record{Number: 1, ChainID: h.ChainID, Anchors: h.AnchorsPrev, Height: 1}}}
		}, ErrSnapshot},
		{"another chain id in the manifest", true, func(h *snapshot.Head, _ *snapshot.Control) { h.ChainID = []byte("writ-other") }, ErrSnapshot},
		{"another chain id in the genesis", true, otherChain, ErrSnapshot},
		{"a genesis not in its canonical form", true, func(_ *snapshot.Head, c *snapshot.Control) {
			c.Genesis = append([]byte(" "), c.Genesis...)
			c.GenesisHash = sha256.Sum256(c.Genesis)
		}, snapshot.ErrNotCanonical},
		{"an anchor whose key is not in the state", true, func(h *snapshot.Head, _ *snapshot.Control) { h.AnchorsPrev = other }, ErrSnapshot},
	} {
		b, err := reseal(t, base, c.edit)
		if (err == nil) != c.encodable {
			t.Errorf("%s: encodes %v", c.name, err)
			continue
		}
		if !c.encodable {
			continue
		}
		dir := filepath.Join(t.TempDir(), "ledger")
		if err := InitSnapshot(dir, b); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
		if err := InitSnapshot(dir, base); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, SnapshotFile), b, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(dir, fold.Ed25519P256{}); !errors.Is(err, c.want) {
			t.Errorf("%s: opened: %v", c.name, err)
		}
	}
}

func TestSnapshotBaseKnowsCarriedOperations(t *testing.T) {
	h := newHistory(t)
	admin, node := gen(t), gen(t)
	h.add(start+10, h.d.grant(&admin, 1))
	h.add(start+20, h.d.enroll(&admin, &node, 1))
	h.add(start+25, h.d.revoke())
	h.add(start+30, h.anchorSet(2))
	base := h.snapshot()
	at := h.d.l.Height()
	full := filepath.Join(t.TempDir(), "full")
	fg := h.d.l.Genesis()
	if err := Init(full, &fg); err != nil {
		t.Fatal(err)
	}
	ref, err := OpenTracked(full, fold.Ed25519P256{})
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range h.blocks {
		if err := ref.ApplyAt(b.height, b.txs, b.time); err != nil {
			t.Fatal(err)
		}
	}
	dir := filepath.Join(t.TempDir(), "ledger")
	if err := InitSnapshot(dir, base); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name    string
		tracked bool
	}{
		{"tracked", true},
		{"untracked", false},
	} {
		open := Open
		if c.tracked {
			open = OpenTracked
		}
		l, err := open(dir, fold.Ed25519P256{})
		if err != nil {
			t.Fatal(err)
		}
		n, revokes := 0, 0
		for _, b := range h.blocks {
			if b.height > at {
				continue
			}
			for _, tx := range b.txs {
				var e op.Envelope
				lim := l.State().Params().Limits
				if e.Decode(tx, &lim) != nil {
					continue
				}
				if e.Op.Kind.IsRevoke() {
					if _, ok := l.Included(e.Op.Author, e.Op.Counter); ok {
						t.Fatalf("%s: a revocation of block %d is listed as included", c.name, b.height)
					}
					revokes++
					continue
				}
				want, ok := ref.Included(e.Op.Author, e.Op.Counter)
				got, gok := l.Included(e.Op.Author, e.Op.Counter)
				if !ok {
					t.Fatalf("the full history does not know an operation of block %d", b.height)
				}
				if gok != c.tracked || c.tracked && (got.ID != want.ID || !got.Carried || got.Height != 0 || got.Time != 0) {
					t.Fatalf("%s: operation of block %d: %+v %v, want %+v", c.name, b.height, got, gok, want)
				}
				n++
			}
		}
		if n < 3 || revokes < 1 {
			t.Fatalf("%s: only %d operations and %d revocations checked", c.name, n, revokes)
		}
		ours, theirs := l.Orphans(), ref.Orphans()
		if len(ours) == 0 || len(ours) != len(theirs) {
			t.Fatalf("%s: %d orphans, the full history %d", c.name, len(ours), len(theirs))
		}
		for i := range ours {
			if ours[i].Known || !theirs[i].Known {
				t.Fatalf("%s: orphan %d known %v, in the full history %v: a snapshot carries no signed time", c.name, i, ours[i].Known, theirs[i].Known)
			}
		}
	}
}

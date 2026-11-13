package anchor

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	abci "github.com/cometbft/cometbft/abci/types"
	"github.com/cometbft/cometbft/privval"
	cmttypes "github.com/cometbft/cometbft/types"

	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

type fixedHead struct {
	h    int64
	hash [32]byte
}

func (f *fixedHead) Height() int64 { return f.h }

func (f *fixedHead) Hash(int64) ([32]byte, bool) { return f.hash, f.h > 0 }

func TestMonoClock(t *testing.T) {
	path := filepath.Join(t.TempDir(), PulseClockFile)
	m, err := openMono(path)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Unix(1_800_000_000, 0)
	for _, c := range []struct {
		name string
		now  time.Time
		want uint64
	}{
		{"first", base, 1_800_000_000},
		{"forward", base.Add(10 * time.Second), 1_800_000_010},
		{"set back", base, 1_800_000_010},
		{"forward again", base.Add(12 * time.Second), 1_800_000_012},
	} {
		if got, err := m.at(c.now); err != nil || got != c.want {
			t.Fatalf("%s: %d %v", c.name, got, err)
		}
	}
	for i := range 5 {
		r, err := openMono(path)
		if err != nil {
			t.Fatal(err)
		}
		got, _ := r.at(base)
		if got < 1_800_000_012 || got > 1_800_000_012+leaseAhead {
			t.Fatalf("restart %d: the clock is at %d", i, got)
		}
	}
	if err := os.WriteFile(path, make([]byte, 8), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := openMono(path); err != ErrPulseClock {
		t.Fatalf("a zero lease: %v", err)
	}
	if err := os.WriteFile(path, []byte{1, 2}, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := openMono(path); err != ErrPulseClock {
		t.Fatalf("malformed file: %v", err)
	}
}

var halt int64 = 1 << 62

var syncing bool

func newPulser(t *testing.T, head *fixedHead) (*pulser, *privval.FilePV, *time.Time, *bool, *bool) {
	t.Helper()
	dir := t.TempDir()
	pv := privval.GenFilePV(filepath.Join(dir, "key.json"), filepath.Join(dir, "state.json"))
	clock, err := openMono(filepath.Join(dir, PulseClockFile))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	held, synced := false, true
	k := key(t, "freshness")
	p := &pulser{chainID: []byte(chainID), key: k, id: pub(&k).ID(), gate: &signGate{pv: pv}, clock: clock,
		now: func() time.Time { return now }, head: head, held: func(time.Time) bool { return held },
		synced: func() bool { return synced }, halted: func(h int64) bool { return h > halt }, syncing: func() bool { return syncing }, kick: make(chan struct{}, 1)}
	return p, pv, &now, &held, &synced
}

func TestPulseSigning(t *testing.T) {
	head := &fixedHead{h: 5}
	head.hash[0] = 7
	p, pv, now, held, synced := newPulser(t, head)
	pk := p.key.Public()
	verify := func(name string, wantT uint64) {
		t.Helper()
		sp := p.cur.Load()
		if sp == nil {
			t.Fatalf("%s: no pulse", name)
		}
		s := sp.pulse.Sigs[0]
		msg := fresh.AppendPulseMessage(nil, []byte(chainID), sp.pulse.Height, &sp.pulse.Hash, s.Time)
		if sp.pulse.Height != uint64(head.h) || sp.pulse.Hash != head.hash || s.Time != wantT || !pk.Verify(msg, &s.Sig) || sp.digest != sp.pulse.Digest() {
			t.Fatalf("%s: pulse %d at %d", name, sp.pulse.Height, s.Time)
		}
	}
	*synced = false
	p.step()
	if p.cur.Load() != nil {
		t.Fatal("signed with an unsynchronized clock")
	}
	*synced, *held = true, true
	p.step()
	if p.cur.Load() != nil {
		t.Fatal("signed while the guard holds")
	}
	*held = false
	if err := p.step(); err != nil {
		t.Fatal(err)
	}
	verify("first", 1_800_000_000)
	*now = now.Add(-time.Minute)
	p.step()
	verify("clock set back", 1_800_000_000)
	*now = now.Add(2 * time.Minute)
	for _, c := range []struct {
		name   string
		height int64
		round  int32
		step   int8
		signs  bool
	}{
		{"prevote of H + 1", 6, 0, 2, true},
		{"precommit of H + 1", 6, 0, 3, false},
		{"a later round of H + 1", 6, 1, 2, false},
		{"H + 2", 7, 0, 1, false},
	} {
		pv.LastSignState.Height, pv.LastSignState.Round, pv.LastSignState.Step = c.height, c.round, c.step
		before := p.cur.Load()
		p.step()
		if (p.cur.Load() != before) != c.signs {
			t.Fatalf("%s: signed %v", c.name, p.cur.Load() != before)
		}
	}
	verify("before the precommit", 1_800_000_060)
	pv.LastSignState.Height, pv.LastSignState.Round, pv.LastSignState.Step = 5, 0, 3
	halt = head.h
	defer func() { halt = 1 << 62 }()
	before := p.cur.Load()
	*now = now.Add(time.Minute)
	p.step()
	if p.cur.Load() != before {
		t.Fatal("signed a pulse for the halt height")
	}
}

func TestPulseAnswer(t *testing.T) {
	head := &fixedHead{h: 3}
	p, _, now, _, synced := newPulser(t, head)
	var nonce fresh.Nonce
	nonce[0] = 1
	if _, err := p.answer(&nonce, false); err != ErrNoPulse {
		t.Fatalf("before a pulse: %v", err)
	}
	p.step()
	*now = now.Add(3 * time.Second)
	b, err := p.answer(&nonce, false)
	if err != nil {
		t.Fatal(err)
	}
	a, err := fresh.DecodeAnswer(b)
	if err != nil {
		t.Fatal(err)
	}
	pk := p.key.Public()
	d := a.Pulse.Digest()
	if a.Anchor != p.id || a.Clock != 1_800_000_003 || !pk.Verify(fresh.AppendAnswerMessage(nil, []byte(chainID), &nonce, &d, a.Clock), &a.Sig) {
		t.Fatalf("answer %d", a.Clock)
	}
	*synced = false
	if _, err := p.answer(&nonce, false); err != ErrUnsynced {
		t.Fatalf("unsynchronized: %v", err)
	}
}

func TestPulseNotWhileCatchingUp(t *testing.T) {
	head := &fixedHead{h: 5}
	p, _, _, _, _ := newPulser(t, head)
	syncing = true
	defer func() { syncing = false }()
	p.step()
	if p.cur.Load() != nil {
		t.Fatal("signed a pulse while catching up")
	}
}

func TestSignGateTimeUnderLock(t *testing.T) {
	dir := t.TempDir()
	g := &signGate{pv: privval.GenFilePV(filepath.Join(dir, "key.json"), filepath.Join(dir, "state.json"))}
	locked := false
	g.before(5, func() (uint64, error) {
		locked = !g.mu.TryLock()
		if !locked {
			g.mu.Unlock()
		}
		return 1, nil
	})
	if !locked {
		t.Fatal("the pulse time was taken outside the lock votes are signed under")
	}
}

func TestHeldReconcilesWithTheMempool(t *testing.T) {
	w := newNet(t, 4)
	w.app.guards = true
	w.block()
	admin := key(t, "admin")
	grant := w.grant(&admin, 1)
	now := time.Unix(int64(w.app.time)+1, 0)
	w.app.clock = func() time.Time { return now }
	w.app.CheckTx(ctx, &abci.RequestCheckTx{Tx: grant, Type: abci.CheckTxType_New})
	late := now.Add(time.Duration(w.app.cfg.GuardSeconds+1) * time.Second)
	if !w.app.heldWith(late, func() cmttypes.Txs { return cmttypes.Txs{grant} }) {
		t.Fatal("an operation waiting in the mempool does not hold the guard")
	}
	if w.app.heldWith(late, func() cmttypes.Txs { return nil }) {
		t.Fatal("an operation gone from the mempool holds the guard")
	}
}

func TestFreshnessDispatch(t *testing.T) {
	head := &fixedHead{h: 3}
	p, _, _, _, synced := newPulser(t, head)
	r := &responder{chainID: []byte(chainID), pulse: p}
	var nonce fresh.Nonce
	for _, c := range []struct {
		name string
		body []byte
		code int
	}{
		{"garbage", []byte{1, 2}, http.StatusBadRequest},
		{"v2 before a pulse", fresh.AppendPulseRequest(nil, &nonce), http.StatusServiceUnavailable},
	} {
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/fresh", bytes.NewReader(c.body)))
		if rec.Code != c.code || c.code == http.StatusServiceUnavailable && strings.TrimSpace(rec.Body.String()) != "unavailable" {
			t.Fatalf("%s: %d %q", c.name, rec.Code, rec.Body.String())
		}
	}
	p.step()
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/fresh", bytes.NewReader(fresh.AppendPulseRequest(nil, &nonce))))
	if _, err := fresh.DecodeAnswer(rec.Body.Bytes()); rec.Code != http.StatusOK || err != nil {
		t.Fatalf("v2: %d %v", rec.Code, err)
	}
	*synced = false
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/fresh", bytes.NewReader(fresh.AppendPulseRequest(nil, &nonce))))
	if rec.Code != http.StatusServiceUnavailable || strings.TrimSpace(rec.Body.String()) != "unavailable" {
		t.Fatalf("unsynchronized: %d %q", rec.Code, rec.Body.String())
	}
}

type fakePeer struct{ b []byte }

func (f *fakePeer) Ask(context.Context, []byte) ([]byte, error) { return f.b, nil }

func TestPulseExchange(t *testing.T) {
	head := &fixedHead{h: 5}
	head.hash[0] = 7
	p, _, _, _, _ := newPulser(t, head)
	other := key(t, "other anchor")
	stranger := key(t, "stranger")
	oid, sid := pub(&other).ID(), pub(&stranger).ID()
	p.keys = func() []fresh.Anchor {
		return []fresh.Anchor{{ID: p.id, Key: p.key.Public()}, {ID: oid, Key: other.Public()}}
	}
	signed := func(k *sig.PrivateKey, id op.KeyID, h uint64, hash [32]byte, tm uint64) fresh.Signed {
		s, _ := k.Sign(nil, fresh.AppendPulseMessage(nil, []byte(chainID), h, &hash, tm))
		return fresh.Signed{Anchor: id, Time: tm, Sig: s}
	}
	answer := func(sigs ...fresh.Signed) []byte {
		slices.SortFunc(sigs, func(a, b fresh.Signed) int { return bytes.Compare(a.Anchor[:], b.Anchor[:]) })
		a := fresh.Answer{Anchor: oid, Pulse: fresh.Pulse{Height: 5, Hash: head.hash, Sigs: sigs}}
		return a.Append(nil)
	}
	p.step()
	forged := signed(&other, oid, 5, head.hash, 1_800_000_009)
	forged.Time++
	p.peers = []asker{&fakePeer{answer(signed(&other, oid, 5, head.hash, 1_800_000_009), signed(&stranger, sid, 5, head.hash, 1_800_000_009))}}
	p.gather(context.Background(), time.Second)
	got := p.cur.Load().pulse.Sigs
	if len(got) != 2 || !slices.ContainsFunc(got, func(s fresh.Signed) bool { return s.Anchor == oid }) {
		t.Fatalf("after the exchange: %d signatures", len(got))
	}
	p.peers = []asker{&fakePeer{answer(forged)}}
	p.gather(context.Background(), time.Second)
	for _, s := range p.cur.Load().pulse.Sigs {
		if s.Anchor == oid && s.Time != 1_800_000_009 {
			t.Fatal("a forged signature replaced a verified one")
		}
	}
	var otherHash [32]byte
	otherHash[0] = 8
	p.keep(5, otherHash, signed(&other, oid, 5, otherHash, 1_800_000_020))
	if cur := p.cur.Load().pulse; cur.Hash != head.hash || slices.ContainsFunc(cur.Sigs, func(s fresh.Signed) bool { return s.Time == 1_800_000_020 }) {
		t.Fatal("a signature for another block at the same height entered the pulse")
	}
	head.h, head.hash = 6, otherHash
	p.keep(6, otherHash, signed(&other, oid, 6, otherHash, 1_800_000_030))
	if cur := p.cur.Load().pulse; cur.Height != 6 || len(cur.Sigs) != 1 {
		t.Fatalf("a new head kept old signatures: height %d, %d signatures", cur.Height, len(cur.Sigs))
	}
}

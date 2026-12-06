package ledger

import (
	"crypto/rand"
	"errors"
	"testing"

	"github.com/crn4/writ/draft"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/state"
)

func (d *dev) upgrade(version, at uint64) []byte {
	d.t.Helper()
	o := op.Op{ChainID: []byte("writ-dev"), Counter: d.l.State().LastCounter(state.NoKey) + 1, NotAfter: d.l.Time() + params.Day, Kind: op.KindUpgrade}
	o.Body.Upgrade = op.Upgrade{Version: version, At: at}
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

func (d *dev) toRules(v uint64) {
	d.t.Helper()
	for cur := d.l.State().Version(d.l.Time()); cur < v; cur = d.l.State().Version(d.l.Time()) {
		T := d.l.Time() + 20
		d.block(d.l.Time()+10, d.upgrade(cur+1, T))
		d.block(T)
	}
}

func TestUnknownRulesLeaveTheLedgerWritable(t *testing.T) {
	d := newDev(t)
	d.toRules(fold.Rules)
	T := d.l.Time() + 100
	d.block(d.l.Time()+10, d.upgrade(fold.Rules+1, T))
	h := d.l.Height()
	for _, c := range []struct {
		name string
		run  func() error
	}{
		{"Block", func() error { _, err := d.l.Block(nil, T); return err }},
		{"Follow", func() error { return d.l.Follow(nil, T, [32]byte{}) }},
		{"ApplyAt", func() error { return d.l.ApplyAt(h+5, nil, T) }},
		{"Tick", func() error { return d.l.Tick(h+5, T) }},
	} {
		if err := c.run(); !errors.Is(err, fold.ErrUpgrade) {
			t.Fatalf("%s at T: %v", c.name, err)
		}
	}
	if d.l.Height() != h {
		t.Fatal("a refused block at T moved the ledger")
	}
	d.block(T - 1)
	d.reopen()
	if d.l.Height() != h+1 {
		t.Fatalf("the ledger after refused blocks: height %d", d.l.Height())
	}
}

func TestVersionIsTheRulesInForceAtTheHead(t *testing.T) {
	d := newDev(t)
	T := d.l.Time() + 20
	d.block(d.l.Time()+10, d.upgrade(1, T))
	for _, c := range []struct {
		name string
		at   uint64
		want uint64
	}{
		{"pending", T - 1, 0},
		{"at T", T, 1},
		{"after T", T + 5, 1},
	} {
		d.block(c.at)
		if v, stored := d.l.Version(), d.l.State().Control().AppVersion; v != c.want || stored != 0 {
			t.Fatalf("%s: rules %d at the head, want %d; stored version %d, want 0", c.name, v, c.want, stored)
		}
	}
	d.reopen()
	if v := d.l.Version(); v != 1 {
		t.Fatalf("reopened: rules %d", v)
	}
}

func TestALedgerOpenedForNewerRulesFollowsTheUpgrade(t *testing.T) {
	d := newDev(t)
	openNewer := func() {
		t.Helper()
		l, err := OpenTrackedFor(d.dir, fold.Ed25519P256{}, fold.Rules+1)
		if err != nil {
			t.Fatal(err)
		}
		d.l = l
	}
	openNewer()
	d.toRules(fold.Rules)
	T := d.l.Time() + 100
	d.block(d.l.Time()+10, d.upgrade(fold.Rules+1, T))
	d.block(T)
	d.block(T + 5)
	h := d.l.Height()
	if v := d.l.Version(); v != fold.Rules+1 {
		t.Fatalf("rules %d after T, want %d", v, fold.Rules+1)
	}
	openNewer()
	if d.l.Height() != h || d.l.Version() != fold.Rules+1 {
		t.Fatalf("reopened: height %d, want %d; rules %d", d.l.Height(), h, d.l.Version())
	}
}

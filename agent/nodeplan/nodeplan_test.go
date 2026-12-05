package nodeplan

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crn4/writ/agent/daemon"
	"github.com/crn4/writ/anchor/anchortest"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/roster/rostertest"
)

type noChoice struct{}

func (noChoice) Choice() ([]dataplane.Choice, uint64) { return nil, 0 }

func TestNewLedgerRefuses(t *testing.T) {
	if _, err := NewLedger(nil, op.KeyID{}, 5, noChoice{}); !errors.Is(err, daemon.ErrConfig) {
		t.Fatalf("got %v", err)
	}
}

type counted struct{ gen uint64 }

func (c *counted) Choice() ([]dataplane.Choice, uint64) { return nil, c.gen }

func TestLedgerGenerationFollowsChoice(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ledger")
	root, fresh := anchortest.Key(t, "root"), anchortest.Key(t, "fresh")
	gen := genesis.Genesis{ChainID: "writ-test", Time: 1700000000, Params: params.Default(), Threshold: 1,
		RootKeys: []genesis.Key{genesis.KeyOf(anchortest.Pub(&root))},
		Anchors:  []genesis.Anchor{{Validator: strings.Repeat("00", 32), Freshness: genesis.KeyOf(anchortest.Pub(&fresh))}}}
	if err := ledger.Init(dir, &gen); err != nil {
		t.Fatal(err)
	}
	l, err := ledger.Open(dir, fold.Ed25519P256{})
	if err != nil {
		t.Fatal(err)
	}
	c := &counted{}
	s, err := NewLedger(l, op.KeyID{1}, 5, c)
	if err != nil {
		t.Fatal(err)
	}
	g := s.Generation()
	if s.Generation() != g {
		t.Fatal("the generation moved without a change")
	}
	c.gen++
	if s.Generation() == g {
		t.Fatal("a changed choice left the generation")
	}
}

func TestLedgerGenerationFollowsTheRules(t *testing.T) {
	rc := rostertest.New(t, "a")
	l := rc.Ledger(t, t.TempDir())
	s, err := NewLedger(l, op.KeyID{1}, 5, &counted{})
	if err != nil {
		t.Fatal(err)
	}
	T := l.Time() + 20
	rc.Schedule(t, l, 1, T)
	for _, c := range []struct {
		name  string
		at    uint64
		moves bool
	}{
		{"an empty block before T", T - 1, false},
		{"the first block at T", T, true},
		{"an empty block after T", T + 1, false},
	} {
		g := s.Generation()
		rc.EmptyAt(t, l, c.at)
		if moved := s.Generation() != g; moved != c.moves {
			t.Fatalf("%s: the generation moved: %v", c.name, moved)
		}
	}
}

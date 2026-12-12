package gate

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

func (w *world) joiner(t *testing.T, seed string) (*anchor, fresh.Signer) {
	t.Helper()
	s := sha256.Sum256([]byte(seed))
	k, err := sig.NewPrivateKey(sig.Ed25519, s[:])
	if err != nil {
		t.Fatal(err)
	}
	p := k.Public()
	pk, _ := op.NewPubKey(p.Alg(), p.AppendBytes(nil))
	return &anchor{w: w, key: k, id: pk.ID()}, fresh.Signer{Anchor: fresh.Anchor{ID: pk.ID(), Key: p}, Power: 1}
}

type host struct{ at *anchor }

func (h *host) Ask(ctx context.Context, req []byte) ([]byte, error) { return h.at.Ask(ctx, req) }

func TestCoverageAfterTheHeadRisesPastASetChange(t *testing.T) {
	for _, tc := range []struct {
		name    string
		size    int
		granted bool
		pinned  bool
		keep    []int
		join    int
		reuse   bool
		answer  []int
		mute    []int
		failing bool
		counted bool
	}{
		{name: "two of three removed, the survivor answers", size: 3, granted: true, keep: []int{0}, answer: []int{0}, counted: true},
		{name: "two of three replaced, the survivor answers", size: 3, granted: true, keep: []int{0}, join: 2, answer: []int{0}, counted: true},
		{name: "two of three replaced, entries of the state", size: 3, granted: true, pinned: true, keep: []int{0}, join: 2, answer: []int{0}, counted: true},
		{name: "two of three replaced, a joiner at a removed anchor's address", size: 3, granted: true, pinned: true, keep: []int{0}, join: 2, reuse: true, answer: []int{0}, mute: []int{1}, counted: true},
		{name: "one of three removed, the removed anchor alone answers", size: 3, granted: true, keep: []int{0, 1}, answer: []int{2}},
		{name: "three joined one, the first anchor alone answers", size: 1, keep: []int{0}, join: 3, answer: []int{0}, mute: []int{0, 1, 2}},
		{name: "two of three replaced, the endpoints not read again", size: 3, granted: true, keep: []int{0}, join: 2, answer: []int{0}, failing: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for range 8 {
				w := newWorld(t)
				w.anchors, w.set, w.signers = w.anchors[:tc.size], w.set[:tc.size], w.signers[:tc.size]
				old := slices.Clone(w.anchors)
				hosts := make([]*host, len(old))
				es := w.entries()
				for i := range es {
					hosts[i] = &host{at: old[i]}
					es[i].Endpoint = hosts[i]
					if tc.pinned {
						es[i].Anchor = old[i].id
					}
				}
				g, err := New(Config{ChainID: chainID, Rule: params, Timeout: time.Second, SavePath: w.path, Drift: time.Minute}, es, w.check, w.sets, w.clock,
					func() time.Time { return time.Unix(int64(w.real), 0) })
				if err != nil {
					t.Fatal(err)
				}
				if tc.granted && !round(t, g, w) {
					t.Fatal("the first round failed")
				}
				w.advance(params.Window + 1)
				var signing, joiners []*anchor
				var after []fresh.Signer
				var next []Entry
				for _, i := range tc.keep {
					e := es[i]
					e.Anchor = old[i].id
					signing, after, next = append(signing, old[i]), append(after, w.signers[i]), append(next, e)
				}
				for j := range tc.join {
					a, s := w.joiner(t, fmt.Sprint("joiner ", j))
					a.silent = slices.Contains(tc.mute, j)
					signing, after, joiners = append(signing, a), append(after, s), append(joiners, a)
					e := Entry{Name: fmt.Sprintf("https://203.0.113.%d:443", j+1), Anchor: a.id, Endpoint: a}
					if tc.reuse && j == 0 {
						hosts[1].at = a
						e.Name, e.Endpoint = es[1].Name, hosts[1]
					}
					next = append(next, e)
				}
				for i, a := range old {
					a.silent = !slices.Contains(tc.answer, i)
					a.asks, a.late = 0, 0
				}
				w.anchors, w.after = signing, after
				failure := errors.New("reroster failed")
				refreshed := 0
				g.SetRefresh(func() error {
					refreshed++
					if tc.failing {
						return failure
					}
					g.SetEndpoints(next)
					return nil
				})
				applied := w.head.Height
				w.head = fresh.Head{Height: 20, Time: w.pulseAt}
				ok, err := g.Round(ctx, w.set, func() uint64 {
					if w.climbed {
						return w.head.Height
					}
					return applied
				})
				if tc.failing != errors.Is(err, failure) || !tc.failing && err != nil {
					t.Fatalf("round error %v", err)
				}
				if !w.climbed || refreshed != 1 {
					t.Fatalf("climbed %v, refreshed %d times", w.climbed, refreshed)
				}
				if ok != tc.counted || g.Fresh() != tc.counted {
					t.Fatalf("round %v fresh %v, want %v; tries %+v", ok, g.Fresh(), tc.counted, g.Tries(nil))
				}
				for i, a := range old {
					kept := slices.Contains(tc.keep, i)
					if a.asks > 1 || !kept && !tc.failing && a.late > 0 {
						t.Fatalf("anchor %d (kept %v) asked %d times, %d after the climb", i, kept, a.asks, a.late)
					}
					if !kept && slices.ContainsFunc(g.rule.State().Counted, func(c fresh.Counted) bool { return c.Anchor == a.id && c.Clock >= w.clock.now }) {
						t.Fatalf("anchor %d, removed at the climbed head, counted", i)
					}
				}
				for j, a := range joiners {
					most := 1
					if tc.reuse && j == 0 {
						most = 2
					}
					if a.asks > most {
						t.Fatalf("joiner %d asked %d times", j, a.asks)
					}
				}
				if tc.reuse {
					if got := g.Tries(nil)[1]; got.Name != es[1].Name || got.Fails != 0 {
						t.Fatalf("the reused address %+v", got)
					}
				}
			}
		})
	}
}

func TestJoinedTwiceAtOneAddress(t *testing.T) {
	w := newWorld(t)
	a, b := w.anchors[0], w.anchors[1]
	c, _ := w.joiner(t, "joiner c")
	d, _ := w.joiner(t, "joiner d")
	at := func(name string, x *anchor) Entry { return Entry{Name: name, Anchor: x.id, Endpoint: x} }
	u1, u2 := "https://192.0.2.1:26660", "https://192.0.2.2:26660"
	eps := []Entry{at(u1, a), at(u2, b)}
	for _, step := range []struct {
		next      []Entry
		added     []op.KeyID
		displaced []int
	}{
		{next: []Entry{at(u1, a), at(u2, c)}, added: []op.KeyID{c.id}, displaced: []int{1}},
		{next: []Entry{at(u1, a), at(u2, c)}, displaced: []int{1}},
		{next: []Entry{at(u1, a), at(u2, d)}, added: []op.KeyID{d.id}, displaced: []int{1, 2}},
	} {
		asked := make([]int, len(eps))
		for i := range asked {
			asked[i] = i
		}
		next, order, displaced, err := joined(eps, asked, nil, step.next)
		if err != nil {
			t.Fatal(err)
		}
		var added []op.KeyID
		for _, e := range next[len(eps):] {
			added = append(added, e.Anchor)
		}
		if !slices.Equal(added, step.added) || !slices.Equal(displaced, step.displaced) || len(order) != len(next) {
			t.Fatalf("added %v displaced %v order %v; want added %v displaced %v", added, displaced, order, step.added, step.displaced)
		}
		eps = next
	}
}

func TestLeftAnchorStatus(t *testing.T) {
	w := newWorld(t)
	w.anchors, w.set, w.signers = w.anchors[:3], w.set[:3], w.signers[:3]
	g := w.gate(t)
	es := w.entries()
	if !round(t, g, w) {
		t.Fatal("the first round failed")
	}
	w.advance(params.Window + 1)
	old := w.anchors
	old[0].silent, old[1].silent = true, true
	w.anchors, w.after = old[:2], w.signers[:2]
	g.SetRefresh(func() error {
		g.SetEndpoints(es)
		return nil
	})
	applied := w.head.Height
	w.head = fresh.Head{Height: 20, Time: w.pulseAt}
	ok, err := g.Round(ctx, w.set, func() uint64 {
		if w.climbed {
			return w.head.Height
		}
		return applied
	})
	if err != nil || ok {
		t.Fatalf("round %v %v", ok, err)
	}
	if got := g.Tries(nil)[2]; got.Code != CodeStale || got.OK == int64(w.real) {
		t.Fatalf("the status of an anchor not in the set at the climbed head %+v", got)
	}
}

func TestNoRefreshWithoutARaise(t *testing.T) {
	w := newWorld(t)
	g := w.gate(t)
	refreshed := 0
	g.SetRefresh(func() error {
		refreshed++
		return nil
	})
	if !round(t, g, w) || refreshed != 0 {
		t.Fatalf("a round at the applied height refreshed %d times", refreshed)
	}
}

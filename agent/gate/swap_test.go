package gate

import (
	"crypto/sha256"
	"slices"
	"testing"

	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

func (w *world) newcomer(t *testing.T) *anchor {
	t.Helper()
	s := sha256.Sum256([]byte("newcomer"))
	k, err := sig.NewPrivateKey(sig.Ed25519, s[:])
	if err != nil {
		t.Fatal(err)
	}
	p := k.Public()
	pk, _ := op.NewPubKey(p.Alg(), p.AppendBytes(nil))
	return &anchor{w: w, key: k, id: pk.ID()}
}

func names(tries []Try) []string {
	out := make([]string, len(tries))
	for i := range tries {
		out[i] = tries[i].Name
	}
	return out
}

func TestEndpointsSwapKeepsTriesByName(t *testing.T) {
	w := newWorld(t)
	g := w.gate(t)
	es := w.entries()
	for _, a := range w.anchors[1:] {
		a.silent = true
	}
	round(t, g, w)
	before := g.Tries(nil)
	if before[1].Fails != 1 {
		t.Fatalf("tries before the swap %+v", before)
	}
	n := w.newcomer(t)
	next := append(slices.Clone(es[1:]), Entry{Name: "https://203.0.113.9:443", Anchor: n.id, Endpoint: n})
	g.SetEndpoints(next)
	after := g.Tries(nil)
	if !slices.Equal(names(after), []string{es[1].Name, es[2].Name, es[3].Name, "https://203.0.113.9:443"}) {
		t.Fatalf("names after the swap %v", names(after))
	}
	for i := range 3 {
		if after[i] != before[i+1] {
			t.Fatalf("%s after the swap %+v, before %+v", after[i].Name, after[i], before[i+1])
		}
	}
	if after[3] != (Try{Name: "https://203.0.113.9:443"}) {
		t.Fatalf("a new endpoint has a history %+v", after[3])
	}
	if g.Endpoints() != 4 {
		t.Fatalf("%d endpoints", g.Endpoints())
	}
}

func TestSetChangesInsideARound(t *testing.T) {
	w := newWorld(t)
	g := w.gate(t)
	n := w.newcomer(t)
	added := Entry{Name: "https://203.0.113.9:443", Anchor: n.id, Endpoint: n}
	es := w.entries()
	w.inCheck = func() { g.SetEndpoints([]Entry{added}) }
	round(t, g, w)
	tries := g.Tries(nil)
	if len(tries) != 1 || tries[0] != (Try{Name: added.Name}) {
		t.Fatalf("a round asked an endpoint added inside it: %+v", tries)
	}
	keys := slices.Clone(w.set)
	g.SetEndpoints(append(slices.Clone(es), added))
	w.advance(params.TTL / 2)
	for _, a := range w.anchors {
		a.silent = true
	}
	round(t, g, w)
	got := g.Tries(nil)[4]
	if got.Code != CodeInvalid || got.Fails > 1 {
		t.Fatalf("an anchor added by a block inside the round, asked with the round's older keys: %+v", got)
	}
	for _, a := range w.anchors {
		a.silent = false
	}
	w.anchors = append(w.anchors, n)
	w.set = append(keys, fresh.Anchor{ID: n.id, Key: n.key.Public()})
	w.signers = append(w.signers, fresh.Signer{Anchor: fresh.Anchor{ID: n.id, Key: n.key.Public()}, Power: 1})
	for range 50 {
		w.advance(params.TTL / 2)
		round(t, g, w)
		if g.Tries(nil)[4].Code == CodeOK {
			break
		}
	}
	if got := g.Tries(nil)[4]; got.Code != CodeOK || got.Fails != 0 {
		t.Fatalf("the added anchor with the next keys: %+v", got)
	}
}

func TestAnswerSignedByTheEntrysAnchor(t *testing.T) {
	cases := []struct {
		name   string
		anchor func(w *world) op.KeyID
		code   Code
	}{
		{"an entry from the configuration takes any anchor of the set", func(*world) op.KeyID { return op.KeyID{} }, CodeOK},
		{"an entry from the state takes its own anchor", func(w *world) op.KeyID { return w.anchors[0].id }, CodeOK},
		{"an entry from the state refuses another anchor", func(w *world) op.KeyID { return w.anchors[1].id }, CodeInvalid},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			g := w.gate(t)
			g.SetEndpoints([]Entry{{Name: "https://203.0.113.9:443", Anchor: c.anchor(w), Endpoint: w.anchors[0]}})
			g.Round(ctx, w.set, func() uint64 { return w.head.Height })
			if got := g.Tries(nil)[0]; got.Code != c.code {
				t.Fatalf("%+v", got)
			}
		})
	}
}

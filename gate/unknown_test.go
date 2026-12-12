package gate

import (
	"crypto/sha256"
	"testing"

	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/sig"
)

func otherSigners(t *testing.T, n int) []fresh.Signer {
	t.Helper()
	var out []fresh.Signer
	for i := range n {
		s := sha256.Sum256([]byte{0xa0, byte(i)})
		k, err := sig.NewPrivateKey(sig.Ed25519, s[:])
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, fresh.Signer{Anchor: fresh.Anchor{ID: [32]byte{0xa0, byte(i)}, Key: k.Public()}, Power: 1})
	}
	return out
}

func TestUnknown(t *testing.T) {
	for _, tc := range []struct {
		name    string
		unknown bool
		setup   func(t *testing.T, w *world)
	}{
		{"every anchor verifies", false, func(*testing.T, *world) {}},
		{"one unverifiable pulse, the others silent", true, func(t *testing.T, w *world) {
			w.signers = otherSigners(t, 4)
			for _, a := range w.anchors[1:] {
				a.silent = true
			}
		}},
		{"one unverifiable pulse and an anchor this node does not know", true, func(t *testing.T, w *world) {
			w.signers = otherSigners(t, 4)
			for _, a := range w.anchors[2:] {
				a.silent = true
			}
			w.set = append(w.set[:1:1], w.set[2:]...)
		}},
		{"one unverifiable pulse and a busy anchor", false, func(t *testing.T, w *world) {
			w.signers = otherSigners(t, 4)
			for _, a := range w.anchors[2:] {
				a.silent = true
			}
			w.anchors[1].status = 503
		}},
		{"every anchor silent", false, func(t *testing.T, w *world) {
			for _, a := range w.anchors {
				a.silent = true
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			tc.setup(t, w)
			g := w.gate(t)
			g.Round(ctx, w.set, func() uint64 { return w.head.Height })
			if got := g.Unknown(); got != tc.unknown {
				t.Fatalf("Unknown() = %v, want %v", got, tc.unknown)
			}
		})
	}
}

func TestUnknownIsForTheLastRound(t *testing.T) {
	w := newWorld(t)
	signers := w.signers
	w.signers = otherSigners(t, 4)
	g := w.gate(t)
	g.Round(ctx, w.set, func() uint64 { return w.head.Height })
	if !g.Unknown() {
		t.Fatal("a round of unverifiable pulses")
	}
	w.signers = signers
	g.Round(ctx, w.set, func() uint64 { return w.head.Height })
	if g.Unknown() {
		t.Fatal("a round of verified pulses after a round of unverifiable ones")
	}
}

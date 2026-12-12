package anchor

import (
	"bytes"
	"slices"
	"testing"

	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

func TestPulseCountsEachHeightOverItsOwnSet(t *testing.T) {
	head := &fixedHead{h: 6}
	head.hash[0] = 7
	p, pv, _, _, _ := newPulser(t, head)
	old, joined := key(t, "old anchor"), key(t, "joined anchor")
	me := fresh.Anchor{ID: p.id, Key: p.key.Public()}
	before := []fresh.Anchor{me, {ID: pub(&old).ID(), Key: old.Public()}}
	after := []fresh.Anchor{me, {ID: pub(&joined).ID(), Key: joined.Public()}}
	p.keys = func(h uint64) ([]fresh.Anchor, bool) {
		switch h {
		case 5:
			return before, true
		case 6:
			return after, true
		}
		return nil, false
	}
	if pv.LastSignState.Height != 0 {
		t.Fatalf("the anchor signed a vote at height %d before its first pulse", pv.LastSignState.Height)
	}
	p.step()
	sp := p.cur.Load()
	if sp == nil || !slices.ContainsFunc(sp.pulse.Sigs, func(s fresh.Signed) bool { return s.Anchor == p.id }) {
		t.Fatalf("a member of the set of the head that has signed no vote yet did not sign the head's pulse: %+v", sp)
	}
	if sp.complete {
		t.Fatalf("one of two signatures counted as complete: %+v", sp)
	}
	signed := func(k *sig.PrivateKey) fresh.Signed {
		s, _ := k.Sign(nil, fresh.AppendPulseMessage(nil, []byte(chainID), 6, &head.hash, 1_800_000_000))
		return fresh.Signed{Anchor: pub(k).ID(), Time: 1_800_000_000, Sig: s}
	}
	p.keep(6, head.hash, signed(&old))
	if p.cur.Load().complete {
		t.Fatal("a signature of an anchor that left the set completed the pulse")
	}
	p.keep(6, head.hash, signed(&joined))
	if !p.cur.Load().complete || p.cur.Load().time == 0 {
		t.Fatal("the signatures of the set after the previous block did not complete the pulse")
	}
	head.h = 9
	p.step()
	if sp := p.cur.Load(); sp.pulse.Height == 9 {
		t.Fatal("signed a pulse for a height whose set the anchor does not know")
	}
}

func TestAnchorKeysAtEachHeight(t *testing.T) {
	w := newNet(t, 7)
	a := w.app
	ids := func(ks []fresh.Anchor, ok bool) []op.KeyID {
		t.Helper()
		if !ok {
			t.Fatal("no set")
		}
		out := make([]op.KeyID, len(ks))
		for i, k := range ks {
			out[i] = k.ID
		}
		slices.SortFunc(out, func(a, b op.KeyID) int { return bytes.Compare(a[:], b[:]) })
		return out
	}
	genesis := ids(a.keysAt(uint64(a.height)))
	if got := ids(a.keysAt(uint64(a.height) + 1)); !slices.Equal(got, genesis) {
		t.Fatal("after InitChain the two sets differ")
	}
	nv, nf := key(t, "new validator"), key(t, "new freshness")
	w.block(w.anchorSet([]op.ValidatorKey{validatorOf(&w.anchors[3])}, []op.Anchor{{Validator: validatorOf(&nv), Freshness: pub(&nf)}}, 1, &nf))
	h := uint64(a.height)
	before, after := ids(a.keysAt(h)), ids(a.keysAt(h+1))
	if !slices.Equal(before, genesis) || slices.Equal(after, genesis) || !slices.Contains(after, pub(&nf).ID()) {
		t.Fatalf("around the change: %x / %x", before, after)
	}
	if _, ok := a.keysAt(h + 2); ok {
		t.Fatal("a set for a height two above the last block")
	}
	if _, ok := a.keysAt(h - 1); ok {
		t.Fatal("a set for a height below the last block")
	}
	w.blocks(1)
	if got := ids(a.keysAt(uint64(a.height))); !slices.Equal(got, after) {
		t.Fatal("a block without a change: the previous set is not the current one")
	}
	w.blocks(3)
	last := w.heights()
	again := newApp(t, w.dir, fold.Ed25519P256{})
	if again.height != last[len(last)-1] {
		t.Fatalf("restarted at %d, snapshots %v", again.height, last)
	}
	if got := ids(again.keysAt(uint64(again.height))); !slices.Equal(got, after) {
		t.Fatal("after a restart from a snapshot the previous set is not restored")
	}
}

func TestAnchorKeysAfterARestartAtAChange(t *testing.T) {
	w := newNet(t, 7)
	genesis, _ := w.app.keysAt(uint64(w.app.height))
	w.blocks(1)
	nv, nf := key(t, "new validator"), key(t, "new freshness")
	w.block(w.anchorSet([]op.ValidatorKey{validatorOf(&w.anchors[3])}, []op.Anchor{{Validator: validatorOf(&nv), Freshness: pub(&nf)}}, 2, &nf))
	h := w.app.height
	if hs := w.heights(); len(hs) == 0 || hs[len(hs)-1] != h {
		t.Fatalf("no snapshot at the change %d: %v", h, hs)
	}
	again := newApp(t, w.dir, fold.Ed25519P256{})
	got, ok := again.keysAt(uint64(h))
	if !ok || len(got) != len(genesis) || slices.ContainsFunc(got, func(k fresh.Anchor) bool { return k.ID == pub(&nf).ID() }) {
		t.Fatalf("the set before the change after a restart: %v", got)
	}
}

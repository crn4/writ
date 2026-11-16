package anchor

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

func TestPulseOverTheAppsSetsAcrossAChange(t *testing.T) {
	w := newNet(t, 7)
	fk := make([]sig.PrivateKey, 7)
	for i := range fk {
		fk[i] = key(t, fmt.Sprintf("freshness %d", i))
	}
	nv, nf := key(t, "new validator"), key(t, "new freshness")
	w.blocks(1)
	w.block(w.anchorSet([]op.ValidatorKey{validatorOf(&w.anchors[3])}, []op.Anchor{{Validator: validatorOf(&nv), Freshness: pub(&nf)}}, 2, &nf))
	c := uint64(w.app.height)
	signers := func(ks ...*sig.PrivateKey) []fresh.Signer {
		var out []fresh.Signer
		for _, k := range ks {
			out = append(out, fresh.Signer{Anchor: fresh.Anchor{ID: pub(k).ID(), Key: k.Public()}, Power: 1})
		}
		return out
	}
	s0 := signers(&fk[0], &fk[1], &fk[2], &fk[3], &fk[4], &fk[5], &fk[6])
	s1 := signers(&fk[0], &fk[1], &fk[2], &fk[4], &fk[5], &fk[6], &nf)
	head := &fixedHead{h: int64(c)}
	head.hash[0] = 1
	p, _, now, _, _ := newPulser(t, head)
	p.key, p.id = fk[0], pub(&fk[0]).ID()
	p.keys = w.app.keysAt
	tm := uint64(now.Unix()) - 3
	answer := func(h uint64, hash [32]byte, ks ...*sig.PrivateKey) []byte {
		var sigs []fresh.Signed
		for _, k := range ks {
			s, _ := k.Sign(nil, fresh.AppendPulseMessage(nil, []byte(chainID), h, &hash, tm))
			sigs = append(sigs, fresh.Signed{Anchor: pub(k).ID(), Time: tm, Sig: s})
		}
		slices.SortFunc(sigs, func(a, b fresh.Signed) int { return bytes.Compare(a.Anchor[:], b.Anchor[:]) })
		a := fresh.Answer{Anchor: sigs[0].Anchor, Pulse: fresh.Pulse{Height: h, Hash: hash, Sigs: sigs}}
		return a.Append(nil)
	}
	has := func(sp *signedPulse, k *sig.PrivateKey) bool {
		return slices.ContainsFunc(sp.pulse.Sigs, func(s fresh.Signed) bool { return s.Anchor == pub(k).ID() })
	}
	check := func(name string, set []fresh.Signer, in, out *sig.PrivateKey) {
		t.Helper()
		sp := p.cur.Load()
		want, ok := fresh.PulseTime([]byte(chainID), &sp.pulse, set)
		if !ok || !sp.complete || sp.time != want || !has(sp, in) || has(sp, out) {
			t.Fatalf("%s: complete %v, time %d, the nodes take %d (%v), kept the right signer %v, the wrong one %v", name, sp.complete, sp.time, want, ok, has(sp, in), has(sp, out))
		}
		var nonce fresh.Nonce
		if _, err := p.answer(&nonce, false); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if len(w.app.peerKeys()) != 8 {
		t.Fatalf("TLS to pulse peers at the change: %d keys", len(w.app.peerKeys()))
	}
	p.step()
	p.setPeers([]asker{&fakePeer{answer(c, head.hash, &fk[1], &fk[2], &fk[3], &fk[4], &nf)}})
	p.gather(context.Background(), time.Second)
	check("the head with the change", s0, &fk[3], &nf)
	head.h, head.hash[0] = int64(c+1), 2
	p.step()
	p.setPeers([]asker{&fakePeer{answer(c+1, head.hash, &fk[1], &fk[2], &fk[3], &fk[4], &nf)}})
	p.gather(context.Background(), time.Second)
	check("the next head, stored before its block is applied", s1, &nf, &fk[3])
	w.blocks(1)
	p.keep(c+1, head.hash)
	check("the next head after its block is applied", s1, &nf, &fk[3])
	if len(w.app.peerKeys()) != 7 {
		t.Fatalf("TLS to pulse peers a block after the change: %d keys", len(w.app.peerKeys()))
	}
	head.h, head.hash[0] = int64(c+3), 3
	p.step()
	p.setPeers([]asker{&fakePeer{answer(c+3, head.hash, &fk[1], &fk[2], &fk[4], &fk[5], &nf)}})
	p.gather(context.Background(), time.Second)
	if sp := p.cur.Load(); sp.pulse.Height != c+1 || !sp.complete {
		t.Fatalf("signed or gathered for a head whose set the anchor does not know: height %d", sp.pulse.Height)
	}
	var full []fresh.Signed
	for _, k := range []*sig.PrivateKey{&fk[1], &fk[2], &fk[4], &fk[5], &nf} {
		s, _ := k.Sign(nil, fresh.AppendPulseMessage(nil, []byte(chainID), c+3, &head.hash, tm))
		full = append(full, fresh.Signed{Anchor: pub(k).ID(), Time: tm, Sig: s})
	}
	p.keep(c+3, head.hash, full...)
	if sp := p.cur.Load(); sp.complete || sp.time != 0 || p.serving().pulse.Height != c+1 {
		t.Fatal("a pulse for a head whose set the anchor does not know counted as complete")
	}
}

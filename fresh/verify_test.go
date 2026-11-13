package fresh

import (
	"crypto/ed25519"
	"testing"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

func pulseSigner(t *testing.T, i byte) (sig.PrivateKey, Signer) {
	seed := make([]byte, ed25519.SeedSize)
	seed[0] = i
	k, err := sig.NewPrivateKey(sig.Ed25519, seed)
	if err != nil {
		t.Fatal(err)
	}
	p := k.Public()
	return k, Signer{Anchor: Anchor{ID: op.KeyID{i}, Key: p}, Power: 1}
}

func TestPulseTimeTwoThirds(t *testing.T) {
	chain := []byte("c")
	var keys []sig.PrivateKey
	var set []Signer
	for i := range 4 {
		k, s := pulseSigner(t, byte(i+1))
		keys, set = append(keys, k), append(set, s)
	}
	sign := func(times ...uint64) Pulse {
		p := Pulse{Height: 3}
		for i, tm := range times {
			if tm == 0 {
				continue
			}
			s, _ := keys[i].Sign(nil, AppendPulseMessage(nil, chain, 3, &p.Hash, tm))
			p.Sigs = append(p.Sigs, Signed{Anchor: set[i].Anchor.ID, Time: tm, Sig: s})
		}
		return p
	}
	for _, c := range []struct {
		name string
		p    Pulse
		set  []Signer
		want uint64
		ok   bool
	}{
		{"all four", sign(100, 101, 102, 103), set, 101, true},
		{"three of four", sign(100, 101, 102, 0), set, 100, true},
		{"two of four", sign(100, 101, 0, 0), set, 0, false},
		{"a faulty high clock does not raise it", sign(100, 101, 102, 9999), set, 101, true},
		{"a signer outside the set", sign(100, 101, 102, 103), set[:3], 100, true},
		{"one anchor", sign(100, 0, 0, 0), set[:1], 100, true},
	} {
		got, ok := PulseTime(chain, &c.p, c.set)
		if got != c.want || ok != c.ok {
			t.Fatalf("%s: %d %v", c.name, got, ok)
		}
	}
	p := sign(100, 101, 102, 103)
	p.Sigs[3].Time = 200
	if got, _ := PulseTime(chain, &p, set); got != 100 {
		t.Fatalf("a forged time counted: %d", got)
	}
}

func TestVerifyAnswer(t *testing.T) {
	k, s := pulseSigner(t, 1)
	var nonce Nonce
	nonce[0] = 7
	a := Answer{Anchor: s.Anchor.ID, Pulse: samplePulse(1), Clock: 50}
	d := a.Pulse.Digest()
	a.Sig, _ = k.Sign(nil, AppendAnswerMessage(nil, []byte("c"), &nonce, &d, 50))
	if !VerifyAnswer([]byte("c"), &nonce, &a, &s.Anchor.Key) {
		t.Fatal("a valid answer refused")
	}
	a.Clock = 51
	if VerifyAnswer([]byte("c"), &nonce, &a, &s.Anchor.Key) {
		t.Fatal("a changed clock accepted")
	}
}

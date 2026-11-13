package fresh

import (
	"bytes"
	"testing"

	"github.com/crn4/writ/op"
)

func samplePulse(n int) Pulse {
	p := Pulse{Height: 7, Sigs: make([]Signed, n)}
	p.Hash[0] = 9
	for i := range p.Sigs {
		p.Sigs[i].Anchor[0] = byte(i + 1)
		p.Sigs[i].Time = uint64(100 + i)
		p.Sigs[i].Sig[0] = byte(i)
	}
	return p
}

func TestPulseRoundTrip(t *testing.T) {
	p := samplePulse(3)
	b := p.Append(nil)
	got, err := DecodePulse(b)
	if err != nil || !bytes.Equal(got.Append(nil), b) {
		t.Fatalf("pulse: %v", err)
	}
	a := Answer{Pulse: p, Clock: 123}
	a.Anchor[0] = 5
	ab := a.Append(nil)
	ga, err := DecodeAnswer(ab)
	if err != nil || !bytes.Equal(ga.Append(nil), ab) || ga.Clock != 123 || ga.Pulse.Digest() != p.Digest() {
		t.Fatalf("answer: %v", err)
	}
}

func TestPulseRefused(t *testing.T) {
	for _, c := range []struct {
		name string
		edit func(p *Pulse)
	}{
		{"no signatures", func(p *Pulse) { p.Sigs = nil }},
		{"height zero", func(p *Pulse) { p.Height = 0 }},
		{"unsorted", func(p *Pulse) { p.Sigs[0].Anchor, p.Sigs[1].Anchor = p.Sigs[1].Anchor, p.Sigs[0].Anchor }},
		{"duplicate anchor", func(p *Pulse) { p.Sigs[1].Anchor = p.Sigs[0].Anchor }},
		{"too many", func(p *Pulse) {
			p.Sigs = make([]Signed, MaxSigners+1)
			for i := range p.Sigs {
				p.Sigs[i].Anchor = op.KeyID{byte(i >> 8), byte(i)}
			}
		}},
	} {
		p := samplePulse(3)
		c.edit(&p)
		if _, err := DecodePulse(p.Append(nil)); err == nil {
			t.Fatalf("%s: accepted", c.name)
		}
	}
	one := samplePulse(1)
	b := one.Append(nil)
	if _, err := DecodePulse(append(b, 0)); err == nil {
		t.Fatal("trailing byte accepted")
	}
}

func TestMessagesDiffer(t *testing.T) {
	var h [32]byte
	var n Nonce
	if bytes.Equal(AppendPulseMessage(nil, []byte("c"), 1, &h, 2)[:len(pulseDomain)], AppendAnswerMessage(nil, []byte("c"), &n, &h, 2)[:len(pulseDomain)]) {
		t.Fatal("pulse and answer share a signing domain")
	}
}

func FuzzDecodeAnswer(f *testing.F) {
	a := Answer{Pulse: samplePulse(2), Clock: 1}
	f.Add(a.Append(nil))
	f.Fuzz(func(t *testing.T, b []byte) {
		got, err := DecodeAnswer(b)
		if err != nil {
			return
		}
		if !bytes.Equal(got.Append(nil), b) {
			t.Fatal("an accepted answer does not encode back to its bytes")
		}
	})
}

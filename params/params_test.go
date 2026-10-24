package params

import (
	"testing"

	"github.com/crn4/writ/codec"
)

func TestDecodeRoundTrip(t *testing.T) {
	p := Default()
	d := codec.NewDecoder(p.Append(nil))
	got, err := Decode(&d)
	if err != nil || got != p || d.Done() != nil {
		t.Fatalf("round trip: %v", err)
	}
}

func TestDecodeRejectsInvalid(t *testing.T) {
	for _, c := range []struct {
		name string
		edit func(p *Params)
	}{
		{"no orphan window", func(p *Params) { p.OrphanWindow = 0 }},
		{"no list", func(p *Params) { p.Limits.MaxList = 0 }},
		{"no daily operations", func(p *Params) { p.DailyOps = 0 }},
		{"more guards than an era holds", func(p *Params) { p.MaxGuards = GuardsCap + 1 }},
	} {
		p := Default()
		c.edit(&p)
		d := codec.NewDecoder(p.Append(nil))
		if _, err := Decode(&d); err == nil {
			t.Errorf("%s: accepted", c.name)
		}
	}
	b := codec.AppendArray(nil, 9)
	for i := range 9 {
		v := uint64(1)
		if i == 0 {
			v = 1 << 40
		}
		b = codec.AppendUint(b, v)
	}
	d := codec.NewDecoder(b)
	if _, err := Decode(&d); err == nil {
		t.Error("a list limit over int32 was accepted")
	}
}

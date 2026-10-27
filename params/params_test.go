package params

import (
	"bytes"
	"encoding/json"
	"strings"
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
		{"no network name", func(p *Params) { p.NetworkName = Label{} }},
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

func TestULA(t *testing.T) {
	u, err := RandomULA(bytes.NewReader([]byte{1, 2, 3, 4, 5}))
	if err != nil || u != (ULA{0xfd, 1, 2, 3, 4, 5}) {
		t.Fatalf("random: %x %v", u, err)
	}
	text, err := u.MarshalText()
	if err != nil || string(text) != "fd01:203:405::/48" {
		t.Fatalf("text: %s %v", text, err)
	}
	var back ULA
	if err := back.UnmarshalText(text); err != nil || back != u {
		t.Fatalf("back: %x %v", back, err)
	}
	for _, bad := range []string{"fc01:203:405::/48", "fd01:203:405::/56", "fd01:203:405::1/48", "10.0.0.0/8", "fd01:203:405::"} {
		if err := back.UnmarshalText([]byte(bad)); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	if _, err := (ULA{}).MarshalText(); err == nil {
		t.Error("a zero prefix marshalled")
	}
	p := Default()
	p.NetworkPrefix = ULA{0xfc}
	if p.Validate() == nil {
		t.Error("a non-ULA network prefix validated")
	}
	b, err := json.Marshal(Default())
	if err != nil || !bytes.Contains(b, []byte(`"NetworkPrefix":"fd00::/48"`)) {
		t.Fatalf("json: %s %v", b, err)
	}
}

func TestLabel(t *testing.T) {
	for _, c := range []struct {
		in string
		ok bool
	}{
		{"writ", true}, {"a", true}, {"office-01", true}, {strings.Repeat("z", 63), true},
		{"", false}, {strings.Repeat("z", 64), false}, {"Writ", false}, {"a.b", false}, {"a_b", false}, {"a b", false},
	} {
		var l Label
		err := l.UnmarshalText([]byte(c.in))
		if (err == nil) != c.ok || (c.ok && string(l.Bytes()) != c.in) {
			t.Errorf("%q: %v %q", c.in, err, l.Bytes())
		}
	}
	if _, err := (Label{}).MarshalText(); err == nil {
		t.Error("an empty label marshalled")
	}
	unnamed := Default()
	unnamed.NetworkName = Label{}
	if unnamed.Validate() == nil {
		t.Error("parameters without a network name validated")
	}
	p := Default()
	b := p.Append(nil)
	i := bytes.LastIndex(b, []byte("writ"))
	b[i] = 'W'
	d := codec.NewDecoder(b)
	if _, err := Decode(&d); err == nil {
		t.Error("a network name outside the label alphabet decoded")
	}
}

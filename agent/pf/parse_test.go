package pf

import "testing"

const mainRules = `scrub-anchor "com.apple/*" all fragment reassemble
scrub-anchor "com.apple.internet-sharing" all fragment reassemble
anchor "com.apple/*" all
anchor "com.apple.internet-sharing" all
`

const mainNat = `nat-anchor "com.apple/*" all
nat-anchor "com.apple.internet-sharing" all
rdr-anchor "com.apple/*" all
rdr-anchor "com.apple.internet-sharing" all
`

func TestHooked(t *testing.T) {
	for _, c := range []struct {
		name       string
		nat, rules string
		filter     bool
		rdr        bool
	}{
		{"system", mainNat, mainRules, true, true},
		{"no rdr anchor", "nat-anchor \"com.apple/*\" all\n", mainRules, true, false},
		{"a rule before the anchor", mainNat, "scrub-anchor \"com.apple/*\" all\npass out quick all\nanchor \"com.apple/*\" all\n", false, true},
		{"reloaded without anchors", "", "pass all\n", false, false},
		{"empty", "", "", false, false},
	} {
		if FilterHooked(c.rules) != c.filter || RdrHooked(c.nat) != c.rdr {
			t.Errorf("%s: filter %v rdr %v", c.name, FilterHooked(c.rules), RdrHooked(c.nat))
		}
	}
}

func TestGatewayHooks(t *testing.T) {
	for _, c := range []struct {
		name       string
		nat, rules string
		want       bool
	}{
		{"system", mainNat, mainRules, true},
		{"no nat anchor", "rdr-anchor \"com.apple/*\" all\n", mainRules, false},
		{"a nat rule before the anchor", "nat on en0 inet from 10.0.0.0/8 to any -> (en0)\n" + mainNat, mainRules, false},
		{"no nat before the anchor", "no nat on en0 all\n" + mainNat, mainRules, false},
		{"rdr before the nat anchor", "rdr-anchor \"x\" all\n" + mainNat, mainRules, true},
		{"no scrub anchor", mainNat, "anchor \"com.apple/*\" all\n", false},
		{"no scrub before the anchor", mainNat, "no scrub in all\n" + mainRules, false},
		{"a scrub rule before the anchor", mainNat, "scrub in all no-df\n" + mainRules, false},
		{"empty", "", "", false},
	} {
		if got := NatHooked(c.nat) && ScrubHooked(c.rules); got != c.want {
			t.Errorf("%s: nat %v scrub %v", c.name, NatHooked(c.nat), ScrubHooked(c.rules))
		}
	}
}

func TestEnabledTokenReferences(t *testing.T) {
	if !Enabled("Status: Enabled for 1 days 00:16:23           Debug: Urgent\n") || Enabled("Status: Disabled for 0 days\n") || Enabled("") {
		t.Fatal("status")
	}
	if tok, ok := Token("pf enabled\nToken : 16653358775526204241\n"); !ok || tok != "16653358775526204241" {
		t.Fatalf("token %q", tok)
	}
	for _, bad := range []string{"", "Token : \n", "Token : 12x\n", "pf enabled\n"} {
		if _, ok := Token(bad); ok {
			t.Fatalf("token from %q", bad)
		}
	}
	refs := "TOKENS:\nPID      Process Name                 TOKEN                    TIMESTAMP\n68773    pfd                          821564611304153909       1 days 00:45:59\n"
	if !Referenced(refs, "821564611304153909") || Referenced(refs, "16653358775526204241") || Referenced(refs, "68773") {
		t.Fatal("references")
	}
}

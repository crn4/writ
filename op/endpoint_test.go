package op

import (
	"testing"

	"github.com/crn4/writ/codec"
)

func FuzzParseEndpoint(f *testing.F) {
	for _, s := range []string{
		"203.0.113.7:26668/26666/0102030405060708090a0b0c0d0e0f1011121314",
		"[2001:db8::7]:26668/26666/0102030405060708090a0b0c0d0e0f1011121314",
		"[::ffff:203.0.113.7]:26668/26666/0102030405060708090a0b0c0d0e0f1011121314",
		"203.0.113.7:0/26666/01",
		"",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		e, err := ParseEndpoint(s)
		if err != nil {
			return
		}
		if !e.Valid() {
			t.Fatalf("%q parsed into an invalid endpoint %+v", s, e)
		}
		back, err := ParseEndpoint(e.String())
		if err != nil || back != e {
			t.Fatalf("%q: %s does not parse back: %v", s, e.String(), err)
		}
		var got Endpoint
		d := codec.NewDecoder(e.Append(nil))
		if err := got.Decode(&d); err != nil || got != e || d.Done() != nil {
			t.Fatalf("%q: the endpoint does not survive its encoding: %+v %v", s, got, err)
		}
	})
}

package bundle

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"
)

func FuzzParse(f *testing.F) {
	good, err := Marshal(valid(f))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(good)
	relayed := valid(f)
	relayed.Anchors = []Anchor{{URL: "https://192.0.2.21:26658", Relay: "192.0.2.8:26662"}, {URL: "https://[2001:db8::1]:26658"}}
	if b, err := json.Marshal(relayed); err == nil {
		f.Add(b)
	}
	f.Add([]byte(`{"version":1}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		n, err := Parse(raw)
		if err != nil {
			return
		}
		var b Bundle
		d := json.NewDecoder(bytes.NewReader(raw))
		d.DisallowUnknownFields()
		if err := d.Decode(&b); err != nil {
			t.Fatalf("accepted, but not a package: %v", err)
		}
		out, err := Marshal(&b)
		if err != nil {
			t.Fatalf("an accepted package does not marshal: %v", err)
		}
		back, err := Parse(out)
		if err != nil || !reflect.DeepEqual(back, n) {
			t.Fatalf("round trip: %v\n%s", err, out)
		}
		var again Bundle
		if err := json.Unmarshal(out, &again); err != nil {
			t.Fatal(err)
		}
		if b2, err := Marshal(&again); err != nil || !bytes.Equal(b2, out) {
			t.Fatalf("not canonical: %v", err)
		}
	})
}

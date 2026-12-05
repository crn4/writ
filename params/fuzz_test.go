package params

import (
	"bytes"
	"testing"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/op"
)

func FuzzDecode(f *testing.F) {
	def := Default()
	f.Add(def.Append(nil))
	other := Params{Limits: op.Limits{MaxList: 7, MaxPathDepth: 3}, NotAfterWindow: 11, OrphanWindow: 13, Quarantine: 1 << 40,
		DailyOps: 1<<32 - 1, NetworkPrefix: ULA{0xfd, 1, 2, 3, 4, 5}, NetworkName: MustLabel("other-net")}
	f.Add(other.Append(nil))
	f.Add(codec.AppendUint(codec.AppendArray(nil, 9), 1<<40))
	f.Fuzz(func(t *testing.T, b []byte) {
		d := codec.NewDecoder(b)
		p, err := Decode(&d)
		if err != nil || d.Done() != nil {
			return
		}
		if p.Validate() != nil {
			t.Fatal("an invalid parameter set decoded")
		}
		if !bytes.Equal(p.Append(nil), b) {
			t.Fatalf("not canonical: %x", b)
		}
		again := codec.NewDecoder(p.Append(nil))
		if q, err := Decode(&again); err != nil || q != p || again.Done() != nil {
			t.Fatalf("round trip: %v", err)
		}
	})
}

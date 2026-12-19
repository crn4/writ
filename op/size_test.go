package op

import (
	"slices"
	"testing"
)

func TestSizeAfterAFailedDecode(t *testing.T) {
	ops := sampleOps(t)
	enc := envelopeFor(&ops[opEnrollDirect])
	var e Envelope
	if err := e.Decode(enc, &testLimits); err != nil || e.Size() != len(enc) {
		t.Fatalf("a valid envelope: %v, size %d of %d", err, e.Size(), len(enc))
	}
	for _, c := range []struct {
		name string
		b    []byte
	}{
		{"a trailing byte", append(slices.Clone(enc), 0)},
		{"truncated", enc[:len(enc)-1]},
		{"empty", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			var e Envelope
			if err := e.Decode(enc, &testLimits); err != nil {
				t.Fatal(err)
			}
			if err := e.Decode(c.b, &testLimits); err == nil || e.Size() != 0 {
				t.Fatalf("%v, size %d", err, e.Size())
			}
		})
	}
}

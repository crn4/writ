package snapshot

import (
	"errors"
	"testing"

	"github.com/crn4/writ/internal/opgen"
)

func TestDecodeHead(t *testing.T) {
	p := DefaultParams()
	in := netBuildInput(t, opgen.Run(opgen.Scenarios[0]))
	f := mustBuild(t, in, &p)
	b := f.Append(nil)
	m, err := DecodeHead(b, &p)
	if err != nil || m.Height != in.Height || m.Time != in.Time {
		t.Fatalf("the whole file: %+v %v", m, err)
	}
	cut := len(b) - len(f.Parts[len(f.Parts)-1]) - 8
	if m, err := DecodeHead(b[:cut], &p); err != nil || m.Height != in.Height {
		t.Fatalf("the head only: %v", err)
	}
	for _, c := range []struct {
		name string
		b    []byte
		want error
	}{
		{"empty", nil, ErrFile},
		{"cut inside the manifest", b[:20], ErrFile},
		{"another version", append([]byte{b[0], 0x01}, b[2:]...), ErrVersion},
	} {
		if _, err := DecodeHead(c.b, &p); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
}

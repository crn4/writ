package codec

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestAppendUintCanonical(t *testing.T) {
	cases := []struct {
		v    uint64
		want string
	}{
		{0, "00"},
		{23, "17"},
		{24, "1818"},
		{255, "18ff"},
		{256, "190100"},
		{65535, "19ffff"},
		{65536, "1a00010000"},
		{4294967295, "1affffffff"},
		{4294967296, "1b0000000100000000"},
		{18446744073709551615, "1bffffffffffffffff"},
	}
	for _, c := range cases {
		got := AppendUint(nil, c.v)
		if hex.EncodeToString(got) != c.want {
			t.Errorf("AppendUint(%d) = %x, want %s", c.v, got, c.want)
		}
		d := NewDecoder(got)
		v, err := d.Uint()
		if err != nil || v != c.v || d.Done() != nil {
			t.Errorf("Uint(%s) = %d, %v", c.want, v, err)
		}
	}
}

func TestAppendItems(t *testing.T) {
	cases := []struct {
		name string
		enc  []byte
		want string
	}{
		{"empty bytes", AppendBytes(nil, nil), "40"},
		{"bytes", AppendBytes(nil, []byte{1, 2, 3, 4}), "4401020304"},
		{"label", AppendLabel(nil, []byte("ietf")), "6469657466"},
		{"array", AppendArray(nil, 3), "83"},
		{"array 25", AppendArray(nil, 25), "9819"},
		{"false", AppendBool(nil, false), "f4"},
		{"true", AppendBool(nil, true), "f5"},
		{"null", AppendNull(nil), "f6"},
	}
	for _, c := range cases {
		if got := hex.EncodeToString(c.enc); got != c.want {
			t.Errorf("%s = %s, want %s", c.name, got, c.want)
		}
	}
}

func TestDecodeRejects(t *testing.T) {
	cases := []struct {
		name string
		in   string
		read func(*Decoder) error
		want error
	}{
		{"uint long form of small", "1817", uintRead, ErrNonCanonical},
		{"uint16 holding byte", "1900ff", uintRead, ErrNonCanonical},
		{"uint32 holding uint16", "1a0000ffff", uintRead, ErrNonCanonical},
		{"uint64 holding uint32", "1b00000000ffffffff", uintRead, ErrNonCanonical},
		{"reserved info", "1c", uintRead, ErrNonCanonical},
		{"indefinite bytes", "5f", bytesRead, ErrNonCanonical},
		{"indefinite array", "9f", arrayRead, ErrNonCanonical},
		{"negative int", "20", uintRead, ErrType},
		{"truncated head", "19ff", uintRead, ErrShort},
		{"truncated bytes", "4401", bytesRead, ErrShort},
		{"empty", "", uintRead, ErrShort},
		{"array longer than input", "9a00010000", arrayRead, ErrLength},
		{"empty label", "60", labelRead, ErrLabel},
		{"label nul", "6100", labelRead, ErrLabel},
		{"label space", "6120", labelRead, ErrLabel},
		{"label upper", "6141", labelRead, ErrLabel},
		{"label underscore", "615f", labelRead, ErrLabel},
		{"label tilde", "617e", labelRead, ErrLabel},
		{"label del", "617f", labelRead, ErrLabel},
		{"label non-ascii", "61c3", labelRead, ErrLabel},
		{"label 64", "7840" + strings.Repeat("61", 64), labelRead, ErrLabel},
		{"bytes as label", "4161", labelRead, ErrType},
		{"uint32 overflow", "1b0000000100000000", uint32Read, ErrRange},
		{"fixed bytes wrong size", "420102", fixed4Read, ErrLength},
		{"bool from null", "f6", boolRead, ErrType},
		{"trailing", "0000", doneAfterUint, ErrTrailing},
	}
	for _, c := range cases {
		d := NewDecoder(unhex(t, c.in))
		if err := c.read(&d); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
}

func uintRead(d *Decoder) error   { _, err := d.Uint(); return err }
func uint32Read(d *Decoder) error { _, err := d.Uint32(); return err }
func bytesRead(d *Decoder) error  { _, err := d.Bytes(); return err }
func labelRead(d *Decoder) error  { _, err := d.Label(); return err }
func arrayRead(d *Decoder) error  { _, err := d.Array(); return err }
func boolRead(d *Decoder) error   { _, err := d.Bool(); return err }
func fixed4Read(d *Decoder) error { var b [4]byte; return d.FixedBytes(b[:]) }

func doneAfterUint(d *Decoder) error {
	if _, err := d.Uint(); err != nil {
		return err
	}
	return d.Done()
}

func TestLabelAccepts(t *testing.T) {
	for _, l := range []string{"a", "0", "-", "office-gw-01", strings.Repeat("z", MaxLabelSize)} {
		d := NewDecoder(AppendLabel(nil, []byte(l)))
		got, err := d.Label()
		if err != nil || string(got) != l {
			t.Errorf("Label(%q) = %q, %v", l, got, err)
		}
	}
}

func TestText(t *testing.T) {
	for _, l := range []string{"", "Any text: #1 / main", strings.Repeat("~", 300)} {
		d := NewDecoder(AppendLabel(nil, []byte(l)))
		got, err := d.Text()
		if err != nil || string(got) != l || d.Done() != nil {
			t.Errorf("Text(%q) = %q, %v", l, got, err)
		}
	}
	for _, in := range []string{"41ff", "62ff", "7800", "f6"} {
		d := NewDecoder(unhex(t, in))
		if _, err := d.Text(); err == nil {
			t.Errorf("Text(%s) accepted", in)
		}
	}
}

func TestNullConsumesOnlyNull(t *testing.T) {
	d := NewDecoder(unhex(t, "f600"))
	if !d.Null() || d.Null() {
		t.Fatal("Null must consume exactly one null")
	}
	if v, err := d.Uint(); err != nil || v != 0 || d.Done() != nil {
		t.Fatal("value after null must remain readable")
	}
}

func TestBytesAreBoundedSubslice(t *testing.T) {
	in := unhex(t, "42010200")
	d := NewDecoder(in)
	b, err := d.Bytes()
	if err != nil || !bytes.Equal(b, []byte{1, 2}) {
		t.Fatalf("Bytes = %x, %v", b, err)
	}
	if cap(b) != len(b) {
		t.Fatal("returned slice must not expose following input")
	}
}

type sample struct {
	version  uint64
	chain    [32]byte
	author   [32]byte
	era      uint64
	counter  uint64
	notAfter uint64
	kind     uint64
	label    []byte
	hasRoute bool
}

func (s *sample) append(dst []byte) []byte {
	dst = AppendArray(dst, 9)
	dst = AppendUint(dst, s.version)
	dst = AppendBytes(dst, s.chain[:])
	dst = AppendBytes(dst, s.author[:])
	dst = AppendUint(dst, s.era)
	dst = AppendUint(dst, s.counter)
	dst = AppendUint(dst, s.notAfter)
	dst = AppendUint(dst, s.kind)
	dst = AppendLabel(dst, s.label)
	return AppendBool(dst, s.hasRoute)
}

func (s *sample) decode(b []byte) error {
	d := NewDecoder(b)
	if err := d.ArrayOf(9); err != nil {
		return err
	}
	var err error
	if s.version, err = d.Uint(); err != nil {
		return err
	}
	if err = d.FixedBytes(s.chain[:]); err != nil {
		return err
	}
	if err = d.FixedBytes(s.author[:]); err != nil {
		return err
	}
	if s.era, err = d.Uint(); err != nil {
		return err
	}
	if s.counter, err = d.Uint(); err != nil {
		return err
	}
	if s.notAfter, err = d.Uint(); err != nil {
		return err
	}
	if s.kind, err = d.Uint(); err != nil {
		return err
	}
	if s.label, err = d.Label(); err != nil {
		return err
	}
	if s.hasRoute, err = d.Bool(); err != nil {
		return err
	}
	return d.Done()
}

func newSample() sample {
	s := sample{version: 1, era: 70000, counter: 123456, notAfter: 1_800_000_000, kind: 7, label: []byte("office-gw-01"), hasRoute: true}
	for i := range s.chain {
		s.chain[i] = byte(i)
		s.author[i] = byte(255 - i)
	}
	return s
}

func TestSampleRoundTrip(t *testing.T) {
	s := newSample()
	enc := s.append(nil)
	var got sample
	if err := got.decode(enc); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.append(nil), enc) {
		t.Fatal("round trip changed encoding")
	}
}

func TestZeroAlloc(t *testing.T) {
	s := newSample()
	buf := make([]byte, 0, 256)
	enc := s.append(nil)
	var got sample
	if n := testing.AllocsPerRun(100, func() { buf = s.append(buf[:0]) }); n != 0 {
		t.Errorf("encode allocs = %v", n)
	}
	if n := testing.AllocsPerRun(100, func() { _ = got.decode(enc) }); n != 0 {
		t.Errorf("decode allocs = %v", n)
	}
}

func BenchmarkEncode(b *testing.B) {
	s := newSample()
	buf := make([]byte, 0, 256)
	b.ReportAllocs()
	for b.Loop() {
		buf = s.append(buf[:0])
	}
}

func BenchmarkDecode(b *testing.B) {
	s := newSample()
	enc := s.append(nil)
	var got sample
	b.ReportAllocs()
	for b.Loop() {
		if err := got.decode(enc); err != nil {
			b.Fatal(err)
		}
	}
}

func FuzzCanonical(f *testing.F) {
	seed := newSample()
	f.Add(seed.append(nil))
	f.Add([]byte{0x83, 0x01, 0x42, 0x01, 0x02, 0xf6})
	f.Add([]byte{0x18, 0x17})
	f.Fuzz(func(t *testing.T, in []byte) {
		d := NewDecoder(in)
		out, err := reencode(&d, nil, 0)
		if err != nil || d.Done() != nil {
			return
		}
		if !bytes.Equal(out, in) {
			t.Fatalf("accepted non-canonical input %x, canonical %x", in, out)
		}
	})
}

func reencode(d *Decoder, dst []byte, depth int) ([]byte, error) {
	if depth > 16 || d.off >= len(d.buf) {
		return nil, ErrShort
	}
	switch ib := d.buf[d.off]; {
	case ib == simpleNull:
		d.off++
		return AppendNull(dst), nil
	case ib == simpleTrue || ib == simpleFalse:
		v, err := d.Bool()
		return AppendBool(dst, v), err
	case ib&majorMask == majorUint:
		v, err := d.Uint()
		return AppendUint(dst, v), err
	case ib&majorMask == majorBytes:
		v, err := d.Bytes()
		return AppendBytes(dst, v), err
	case ib&majorMask == majorText:
		v, err := d.Label()
		return AppendLabel(dst, v), err
	case ib&majorMask == majorArray:
		n, err := d.Array()
		if err != nil {
			return nil, err
		}
		dst = AppendArray(dst, uint64(n))
		for range n {
			if dst, err = reencode(d, dst, depth+1); err != nil {
				return nil, err
			}
		}
		return dst, nil
	}
	return nil, ErrType
}

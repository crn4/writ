package qr

import (
	"bytes"
	"errors"
	"testing"
)

func TestVersions(t *testing.T) {
	for _, c := range []struct {
		n, version int
	}{{1, 1}, {14, 1}, {15, 2}, {213, 10}, {214, 11}, {385, 15}, {412, 15}} {
		code, err := Encode(bytes.Repeat([]byte("a"), c.n))
		if err != nil || code.Version != c.version || code.Size != 17+4*c.version {
			t.Errorf("%d bytes: %v, %+v", c.n, err, code)
		}
	}
	if _, err := Encode(bytes.Repeat([]byte("a"), 413)); !errors.Is(err, ErrLong) {
		t.Fatalf("413 bytes: %v", err)
	}
}

func TestFormatBitsDecode(t *testing.T) {
	c, err := Encode([]byte("writ1:test"))
	if err != nil {
		t.Fatal(err)
	}
	v := 0
	for i := range 6 {
		v |= b2i(c.Dark(8, i)) << i
	}
	v |= b2i(c.Dark(8, 7))<<6 | b2i(c.Dark(8, 8))<<7 | b2i(c.Dark(7, 8))<<8
	for i := 9; i < 15; i++ {
		v |= b2i(c.Dark(14-i, 8)) << i
	}
	w := 0
	for i := range 8 {
		w |= b2i(c.Dark(c.Size-1-i, 8)) << i
	}
	for i := 8; i < 15; i++ {
		w |= b2i(c.Dark(8, c.Size-15+i)) << i
	}
	if v != w || (v^0x5412)>>13 != 0 || !c.Dark(8, c.Size-8) {
		t.Fatalf("format copies %015b %015b", v, w)
	}
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func TestRemainderOfACodeword(t *testing.T) {
	data := []byte{0x40, 0xd2, 0x75, 0x47, 0x76, 0x17, 0x32, 0x06, 0x27, 0x26, 0x96, 0xc6, 0xc6, 0x96, 0x70, 0xec}
	want := []byte{0xbc, 0x2a, 0x90, 0x13, 0x6b, 0xaf, 0xef, 0xfd, 0x4b, 0xe0}
	if got := remainder(data, generator(10)); !bytes.Equal(got, want) {
		t.Fatalf("got %x", got)
	}
}

func TestText(t *testing.T) {
	c, err := Encode([]byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	lines := c.Text(2)
	if len(lines) != (c.Size+4+1)/2 || len([]rune(lines[0])) != c.Size+4 {
		t.Fatalf("%d lines of %d", len(lines), len([]rune(lines[0])))
	}
}

func FuzzEncode(f *testing.F) {
	f.Add([]byte("writ1:abc"))
	f.Fuzz(func(t *testing.T, b []byte) {
		c, err := Encode(b)
		if err != nil {
			if len(b) <= 412 {
				t.Fatalf("%d bytes refused", len(b))
			}
			return
		}
		if len(b) > 412 || c.Version < MinVersion || c.Version > MaxVersion {
			t.Fatalf("%d bytes in version %d", len(b), c.Version)
		}
	})
}

func TestReadBack(t *testing.T) {
	for _, n := range []int{1, 20, 100, 213, 300, 412} {
		data := bytes.Repeat([]byte{0x5a, 0x17, 0xc3}, n)[:n]
		c, err := Encode(data)
		if err != nil {
			t.Fatal(err)
		}
		v := 0
		for i := range 6 {
			v |= b2i(c.Dark(8, i)) << i
		}
		v |= b2i(c.Dark(8, 7))<<6 | b2i(c.Dark(8, 8))<<7 | b2i(c.Dark(7, 8))<<8
		for i := 9; i < 15; i++ {
			v |= b2i(c.Dark(14-i, 8)) << i
		}
		mask := (v ^ 0x5412) >> 10 & 7
		want := codewords(c.Version, data)
		var got []byte
		i := 0
		for right := c.Size - 1; right >= 1; right -= 2 {
			if right == 6 {
				right = 5
			}
			for vert := range c.Size {
				y := vert
				if (right+1)&2 == 0 {
					y = c.Size - 1 - vert
				}
				for j := range 2 {
					x := right - j
					if c.fixed[y*c.Size+x] || i >= 8*len(want) {
						continue
					}
					if i%8 == 0 {
						got = append(got, 0)
					}
					if c.Dark(x, y) != masked(mask, x, y) {
						got[i/8] |= 0x80 >> uint(i%8)
					}
					i++
				}
			}
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("%d bytes, version %d, mask %d: the modules do not read back", n, c.Version, mask)
		}
	}
}

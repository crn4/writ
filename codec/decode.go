package codec

import (
	"encoding/binary"
	"errors"
	"math"
)

var (
	ErrShort        = errors.New("codec: unexpected end of input")
	ErrType         = errors.New("codec: unexpected item type")
	ErrNonCanonical = errors.New("codec: non-canonical encoding")
	ErrLength       = errors.New("codec: unexpected length")
	ErrRange        = errors.New("codec: value out of range")
	ErrLabel        = errors.New("codec: not an LDH label")
	ErrTrailing     = errors.New("codec: trailing bytes")
)

const MaxLabelSize = 63

type Decoder struct {
	buf []byte
	off int
}

func NewDecoder(b []byte) Decoder {
	return Decoder{buf: b}
}

func (d *Decoder) Offset() int {
	return d.off
}

func (d *Decoder) Since(start int) []byte {
	return d.buf[start:d.off:d.off]
}

func (d *Decoder) Done() error {
	if d.off != len(d.buf) {
		return ErrTrailing
	}
	return nil
}

func (d *Decoder) Uint() (uint64, error) {
	return d.head(majorUint)
}

func (d *Decoder) Uint32() (uint32, error) {
	v, err := d.head(majorUint)
	if err != nil {
		return 0, err
	}
	if v > math.MaxUint32 {
		return 0, ErrRange
	}
	return uint32(v), nil
}

func (d *Decoder) Bytes() ([]byte, error) {
	return d.payload(majorBytes)
}

func (d *Decoder) FixedBytes(dst []byte) error {
	b, err := d.payload(majorBytes)
	if err != nil {
		return err
	}
	if len(b) != len(dst) {
		return ErrLength
	}
	copy(dst, b)
	return nil
}

func (d *Decoder) Label() ([]byte, error) {
	b, err := d.payload(majorText)
	if err != nil {
		return nil, err
	}
	if !ValidLabel(b) {
		return nil, ErrLabel
	}
	return b, nil
}

func ValidLabel(b []byte) bool {
	if len(b) == 0 || len(b) > MaxLabelSize {
		return false
	}
	for _, c := range b {
		if !labelBytes[c] {
			return false
		}
	}
	return true
}

var labelBytes = func() (t [256]bool) {
	for c := 'a'; c <= 'z'; c++ {
		t[c] = true
	}
	for c := '0'; c <= '9'; c++ {
		t[c] = true
	}
	t['-'] = true
	return t
}()

func (d *Decoder) Array() (int, error) {
	n, err := d.head(majorArray)
	if err != nil {
		return 0, err
	}
	if n > uint64(len(d.buf)-d.off) {
		return 0, ErrLength
	}
	return int(n), nil
}

func (d *Decoder) ArrayOf(n int) error {
	got, err := d.Array()
	if err != nil {
		return err
	}
	if got != n {
		return ErrLength
	}
	return nil
}

func (d *Decoder) Bool() (bool, error) {
	if d.off >= len(d.buf) {
		return false, ErrShort
	}
	switch d.buf[d.off] {
	case simpleTrue:
		d.off++
		return true, nil
	case simpleFalse:
		d.off++
		return false, nil
	}
	return false, ErrType
}

func (d *Decoder) Null() bool {
	if d.off < len(d.buf) && d.buf[d.off] == simpleNull {
		d.off++
		return true
	}
	return false
}

func (d *Decoder) payload(major byte) ([]byte, error) {
	n, err := d.head(major)
	if err != nil {
		return nil, err
	}
	if n > uint64(len(d.buf)-d.off) {
		return nil, ErrShort
	}
	b := d.buf[d.off : d.off+int(n) : d.off+int(n)]
	d.off += int(n)
	return b, nil
}

func (d *Decoder) head(major byte) (uint64, error) {
	if d.off >= len(d.buf) {
		return 0, ErrShort
	}
	ib := d.buf[d.off]
	if ib&majorMask != major {
		return 0, ErrType
	}
	info := ib & infoMask
	if info < info8 {
		d.off++
		return uint64(info), nil
	}
	if info > info64 {
		return 0, ErrNonCanonical
	}
	size := 1 << (info - info8)
	if len(d.buf)-d.off-1 < size {
		return 0, ErrShort
	}
	v := readUint(d.buf[d.off+1:], size)
	if v < smallestFor(size) {
		return 0, ErrNonCanonical
	}
	d.off += 1 + size
	return v, nil
}

func readUint(b []byte, size int) uint64 {
	switch size {
	case 1:
		return uint64(b[0])
	case 2:
		return uint64(binary.BigEndian.Uint16(b))
	case 4:
		return uint64(binary.BigEndian.Uint32(b))
	}
	return binary.BigEndian.Uint64(b)
}

func smallestFor(size int) uint64 {
	if size == 1 {
		return uint64(info8)
	}
	return 1 << (4 * size)
}

func (d *Decoder) Text() ([]byte, error) {
	return d.payload(majorText)
}

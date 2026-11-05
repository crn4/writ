package snapshot

import (
	"errors"

	"github.com/crn4/writ/codec"
)

var (
	ErrPage     = errors.New("snapshot: malformed page of operations")
	ErrSequence = errors.New("snapshot: operation height or time out of order or out of bounds")
)

const minEntryBytes = 5

type Entry struct {
	Height uint64
	Time   uint64
	Tx     []byte
}

type sequence struct {
	height, time uint64
	bounds       Bounds
}

func (s *sequence) next(h, t uint64) bool {
	switch {
	case h == 0, t == 0, h > s.bounds.Height, t > s.bounds.Time,
		h == s.bounds.Height && t != s.bounds.Time,
		h < s.height, h == s.height && t != s.time, t < s.time:
		return false
	}
	s.height, s.time = h, t
	return true
}

func appendEntry(dst []byte, e *Entry) []byte {
	dst = codec.AppendArray(dst, 3)
	dst = codec.AppendUint(dst, e.Height)
	dst = codec.AppendUint(dst, e.Time)
	return codec.AppendBytes(dst, e.Tx)
}

func decodeEntry(d *codec.Decoder, e *Entry) error {
	if err := d.ArrayOf(3); err != nil {
		return err
	}
	var err error
	if e.Height, err = d.Uint(); err != nil {
		return err
	}
	if e.Time, err = d.Uint(); err != nil {
		return err
	}
	if e.Tx, err = d.Bytes(); err != nil {
		return err
	}
	if len(e.Tx) == 0 {
		return codec.ErrLength
	}
	return nil
}

func arrayHeadSize(n int) int {
	switch {
	case n < 24:
		return 1
	case n <= 0xff:
		return 2
	case n <= 0xffff:
		return 3
	}
	return 5
}

type PageReader struct {
	seq       sequence
	d         codec.Decoder
	left      int
	count     uint64
	maxOps    uint64
	pageBytes int
	err       error
}

func (r *PageReader) Reset(p *Params, b Bounds) {
	*r = PageReader{seq: sequence{bounds: b}, maxOps: uint64(p.MaxOps), pageBytes: p.PageBytes}
}

func (r *PageReader) Open(page []byte) error {
	if r.err != nil {
		return r.err
	}
	if r.left != 0 {
		return r.fail(ErrPage)
	}
	if len(page) > r.pageBytes {
		return r.fail(ErrLimit)
	}
	r.d = codec.NewDecoder(page)
	n, err := r.d.Array()
	if err != nil || n == 0 {
		return r.fail(ErrPage)
	}
	if uint64(n) > r.maxOps-r.count {
		return r.fail(ErrLimit)
	}
	r.left = n
	return nil
}

func (r *PageReader) Next() (Entry, bool) {
	var e Entry
	if r.left == 0 || r.err != nil {
		return e, false
	}
	if decodeEntry(&r.d, &e) != nil {
		r.fail(ErrPage)
		return Entry{}, false
	}
	if !r.seq.next(e.Height, e.Time) {
		r.fail(ErrSequence)
		return Entry{}, false
	}
	r.left--
	r.count++
	if r.left == 0 && r.d.Done() != nil {
		r.fail(ErrPage)
		return Entry{}, false
	}
	return e, true
}

func (r *PageReader) fail(err error) error {
	r.err, r.left = err, 0
	return err
}

func (r *PageReader) Err() error {
	return r.err
}

func (r *PageReader) Count() uint64 {
	return r.count
}

func (r *PageReader) Last() Bounds {
	return Bounds{Height: r.seq.height, Time: r.seq.time}
}

type PageWriter struct {
	seq       sequence
	pageBytes int
	maxOps    uint64
	count     uint64
	body      []byte
	n         int
	pages     [][]byte
}

func NewPageWriter(p *Params, b Bounds) *PageWriter {
	w := &PageWriter{}
	w.Reset(p, b)
	return w
}

func (w *PageWriter) Reset(p *Params, b Bounds) {
	*w = PageWriter{seq: sequence{bounds: b}, pageBytes: p.PageBytes, maxOps: uint64(p.MaxOps), body: w.body[:0], pages: w.pages[:0:0]}
}

func (w *PageWriter) Add(e Entry) error {
	if len(e.Tx) == 0 {
		return ErrPage
	}
	if w.count == w.maxOps {
		return ErrLimit
	}
	seq := w.seq
	if !seq.next(e.Height, e.Time) {
		return ErrSequence
	}
	mark := len(w.body)
	w.body = appendEntry(w.body, &e)
	if arrayHeadSize(1)+len(w.body)-mark > w.pageBytes {
		w.body = w.body[:mark]
		return ErrLimit
	}
	if arrayHeadSize(w.n+1)+len(w.body) > w.pageBytes {
		w.emit(w.body[:mark])
		w.body = append(w.body[:0], w.body[mark:]...)
	}
	w.seq = seq
	w.n++
	w.count++
	return nil
}

func (w *PageWriter) Pages() [][]byte {
	w.flush()
	return w.pages
}

func (w *PageWriter) Count() uint64 {
	return w.count
}

func (w *PageWriter) flush() {
	if w.n > 0 {
		w.emit(w.body)
		w.body = w.body[:0]
	}
}

func (w *PageWriter) emit(body []byte) {
	page := make([]byte, 0, arrayHeadSize(w.n)+len(body))
	page = append(codec.AppendArray(page, uint64(w.n)), body...)
	w.pages = append(w.pages, page)
	w.n = 0
}

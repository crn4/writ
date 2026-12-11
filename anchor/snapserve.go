package anchor

import (
	"errors"
	"io"
	"net/http"
	"strconv"

	"github.com/crn4/writ/anchor/limit"
	"github.com/crn4/writ/codec"
)

const maxSnapshotQuery = 32

var (
	ErrNoSnapshot   = errors.New("anchor: no snapshot below that height")
	ErrSnapshotGone = errors.New("anchor: that snapshot is no longer served")
)

type snapServer struct {
	store *Store
	sizer sizer
}

func (s *snapServer) pick(below, height uint64) (int64, error) {
	served := s.store.Served()
	if height != 0 {
		for _, h := range served {
			if uint64(h) == height {
				return h, nil
			}
		}
		return 0, ErrSnapshotGone
	}
	for i := len(served) - 1; i >= 0; i-- {
		if uint64(served[i]) < below {
			return served[i], nil
		}
	}
	return 0, ErrNoSnapshot
}

func (s *snapServer) serve(w http.ResponseWriter, req *http.Request) {
	body, err := limit.Bytes(req, maxSnapshotQuery)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	d := codec.NewDecoder(body)
	below, height, off, err := snapshotQuery(&d)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	h, err := s.pick(below, height)
	if err != nil {
		snapError(w, err)
		return
	}
	f, err := s.store.Open(h)
	if err != nil {
		snapError(w, ErrSnapshotGone)
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		http.Error(w, "the snapshot cannot be read", http.StatusInternalServerError)
		return
	}
	size := info.Size()
	if int64(off) >= size {
		http.Error(w, ErrRange.Error(), http.StatusBadRequest)
		return
	}
	n := size - int64(off)
	src := limit.Source(req)
	budget, took, _ := s.sizer.take(src, 1, int(n))
	if took {
		defer s.sizer.heavy.Release(src)
	}
	n = min(n, int64(budget))
	head := codec.AppendArray(make([]byte, 0, 40), 3)
	head = codec.AppendUint(codec.AppendUint(head, uint64(h)), uint64(size))
	head = codec.AppendBytesHead(head, uint64(n))
	w.Header().Set("Content-Type", "application/cbor")
	w.Header().Set("Content-Length", strconv.FormatInt(int64(len(head))+n, 10))
	if _, err := w.Write(head); err != nil {
		return
	}
	io.Copy(w, io.NewSectionReader(f, int64(off), n))
}

func snapError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrNoSnapshot):
		http.Error(w, err.Error(), http.StatusNotFound)
	case errors.Is(err, ErrSnapshotGone):
		http.Error(w, err.Error(), http.StatusGone)
	default:
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func snapshotQuery(d *codec.Decoder) (uint64, uint64, uint64, error) {
	if err := d.ArrayOf(3); err != nil {
		return 0, 0, 0, err
	}
	var v [3]uint64
	for i := range v {
		x, err := d.Uint()
		if err != nil {
			return 0, 0, 0, err
		}
		if x > 1<<62 {
			return 0, 0, 0, ErrRange
		}
		v[i] = x
	}
	return v[0], v[1], v[2], d.Done()
}

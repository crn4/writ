package follow

import (
	"errors"
	"os"
	"path/filepath"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/ledger"
)

const savedVersion = 1

var (
	ErrSaved  = errors.New("follow: the saved head is damaged")
	ErrRebind = errors.New("follow: the trusted block is not above the ledger and is not the one the ledger was built under")
)

type Saved struct {
	Root Trust
	Head Trust
}

func (s *Saved) Append(dst []byte) []byte {
	dst = codec.AppendArray(dst, 5)
	dst = codec.AppendUint(dst, savedVersion)
	dst = codec.AppendUint(dst, uint64(s.Root.Height))
	dst = codec.AppendBytes(dst, s.Root.Hash[:])
	dst = codec.AppendUint(dst, uint64(s.Head.Height))
	return codec.AppendBytes(dst, s.Head.Hash[:])
}

func DecodeSaved(b []byte) (Saved, error) {
	var s Saved
	d := codec.NewDecoder(b)
	if d.ArrayOf(5) != nil {
		return Saved{}, ErrSaved
	}
	if v, err := d.Uint(); err != nil || v != savedVersion {
		return Saved{}, ErrSaved
	}
	r, err := d.Uint()
	if err != nil || r == 0 || r > 1<<62 || d.FixedBytes(s.Root.Hash[:]) != nil {
		return Saved{}, ErrSaved
	}
	h, err := d.Uint()
	if err != nil || h > 1<<62 || d.FixedBytes(s.Head.Hash[:]) != nil || d.Done() != nil {
		return Saved{}, ErrSaved
	}
	s.Root.Height, s.Head.Height = int64(r), int64(h)
	return s, nil
}

func LoadSaved(path string) (Saved, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Saved{}, err
	}
	return DecodeSaved(b)
}

func Bound(l *ledger.Ledger, root Trust, saved *Saved) error {
	if saved == nil || saved.Root == root || root.Height > int64(l.Height()) {
		return nil
	}
	return ErrRebind
}

func (p *Pinned) Saved(prev Saved) Saved {
	if st, _ := p.Standing(); st != Trusted {
		return prev
	}
	next := Saved{Root: p.root, Head: prev.Head}
	if p.last.Height > 0 {
		next.Head = p.last
	}
	return next
}

func SaveSaved(path string, s Saved) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(s.Append(nil)); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

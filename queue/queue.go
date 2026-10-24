package queue

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/crn4/writ/draft"
	"github.com/crn4/writ/op"
)

const (
	ext    = ".draft"
	revoke = "revoke-"
)

var (
	ErrCounter = errors.New("queue: counter already queued or used")
	ErrGap     = errors.New("queue: a counter is missing before this one")
	ErrName    = errors.New("queue: not a draft name")
	ErrLater   = errors.New("queue: later counters of this author are queued")
)

func validName(name string) bool {
	if h, ok := strings.CutPrefix(name, revoke); ok {
		_, err := hex.DecodeString(h)
		return err == nil && len(h) == 16 && strings.ToLower(h) == h
	}
	c, err := strconv.ParseUint(name, 10, 32)
	return err == nil && c != 0 && strconv.FormatUint(c, 10) == name
}

type Queue struct {
	dir string
}

func New(dir string) *Queue {
	return &Queue{dir: dir}
}

func (q *Queue) authorDir(author op.KeyID) string {
	name := "root"
	if !author.IsRoot() {
		name = hex.EncodeToString(author[:])
	}
	return filepath.Join(q.dir, name)
}

func (q *Queue) path(author op.KeyID, name string) string {
	return filepath.Join(q.authorDir(author), name+ext)
}

func Name(d *draft.Draft) string {
	if d.Op.Kind.IsRevoke() {
		h := sha256.Sum256(d.Message())
		return revoke + hex.EncodeToString(h[:8])
	}
	return strconv.FormatUint(d.Op.Counter, 10)
}

func (q *Queue) Revokes(author op.KeyID) ([]string, error) {
	entries, err := os.ReadDir(q.authorDir(author))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		name, ok := strings.CutSuffix(e.Name(), ext)
		if ok && e.Type().IsRegular() && strings.HasPrefix(name, revoke) && validName(name) {
			out = append(out, name)
		}
	}
	return out, nil
}

func (q *Queue) Counters(author op.KeyID) ([]uint64, error) {
	entries, err := os.ReadDir(q.authorDir(author))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []uint64
	for _, e := range entries {
		name, ok := strings.CutSuffix(e.Name(), ext)
		if !ok || !e.Type().IsRegular() {
			continue
		}
		c, err := strconv.ParseUint(name, 10, 32)
		if err != nil || c == 0 || strconv.FormatUint(c, 10) != name {
			continue
		}
		out = append(out, c)
	}
	slices.Sort(out)
	return out, nil
}

func (q *Queue) Next(author op.KeyID, last uint64) (uint64, error) {
	cs, err := q.Counters(author)
	if err != nil {
		return 0, err
	}
	if len(cs) > 0 {
		last = max(last, cs[len(cs)-1])
	}
	return last + 1, nil
}

func (q *Queue) Put(d *draft.Draft, last uint64) (string, error) {
	o := &d.Op
	if o.Kind.IsRevoke() {
		return q.put(d)
	}
	cs, err := q.Counters(o.Author)
	if err != nil {
		return "", err
	}
	if o.Counter <= last || slices.Contains(cs, o.Counter) {
		return "", ErrCounter
	}
	if want, _ := q.Next(o.Author, last); o.Counter != want {
		return "", ErrGap
	}
	return q.put(d)
}

func (q *Queue) put(d *draft.Draft) (string, error) {
	if err := os.MkdirAll(q.authorDir(d.Op.Author), 0o700); err != nil {
		return "", err
	}
	name := Name(d)
	if err := write(q.path(d.Op.Author, name), d.Append(nil), os.O_EXCL); err != nil {
		return "", err
	}
	return name, nil
}

func (q *Queue) Update(d *draft.Draft) error {
	return write(q.path(d.Op.Author, Name(d)), d.Append(nil), os.O_TRUNC)
}

func (q *Queue) Get(author op.KeyID, name string, lim *op.Limits) (*draft.Draft, error) {
	if !validName(name) {
		return nil, ErrName
	}
	b, err := os.ReadFile(q.path(author, name))
	if err != nil {
		return nil, err
	}
	d, err := draft.Decode(b, lim)
	if err != nil {
		return nil, err
	}
	if d.Op.Author != author || Name(d) != name {
		return nil, ErrCounter
	}
	return d, nil
}

func (q *Queue) Done(author op.KeyID, name string) error {
	if !validName(name) {
		return ErrName
	}
	return os.Remove(q.path(author, name))
}

func (q *Queue) Drop(author op.KeyID, name string, later bool) ([]string, error) {
	if !validName(name) {
		return nil, ErrName
	}
	dropped := []string{name}
	if !strings.HasPrefix(name, revoke) {
		c, _ := strconv.ParseUint(name, 10, 32)
		cs, err := q.Counters(author)
		if err != nil {
			return nil, err
		}
		for _, n := range cs {
			if n > c {
				if !later {
					return nil, ErrLater
				}
				dropped = append(dropped, strconv.FormatUint(n, 10))
			}
		}
	}
	for _, n := range dropped {
		if err := os.Remove(q.path(author, n)); err != nil {
			return nil, err
		}
	}
	return dropped, nil
}

func (q *Queue) Authors() ([]op.KeyID, error) {
	entries, err := os.ReadDir(q.dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []op.KeyID
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		var id op.KeyID
		if e.Name() != "root" {
			raw, err := hex.DecodeString(e.Name())
			if err != nil || len(raw) != len(id) {
				continue
			}
			copy(id[:], raw)
		}
		out = append(out, id)
	}
	return out, nil
}

func write(path string, b []byte, mode int) error {
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.Write(b); err != nil {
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
	if mode == os.O_EXCL {
		err = os.Link(tmp, path)
	} else {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}

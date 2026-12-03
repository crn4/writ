package state_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/state"
)

func controlRecord(s *state.State) []byte {
	return s.AppendRecord(nil, state.SectionControl, 0)
}

func restored(s *state.State, edit func([]byte) []byte) (*state.State, error) {
	l := state.NewLoader()
	counts := [state.Sections]int{1, s.KeyCount(), s.EraCount(), s.FactCount()}
	for sec := range state.Sections {
		for id := range counts[sec] {
			rec := s.AppendRecord(nil, sec, uint32(id))
			if sec == state.SectionControl {
				rec = edit(rec)
			}
			d := codec.NewDecoder(rec)
			if err := l.Add(sec, &d); err != nil {
				return nil, err
			}
			if err := d.Done(); err != nil {
				return nil, err
			}
		}
	}
	return l.Finish()
}

func TestVersionSwitch(t *testing.T) {
	w := newWorld(t)
	s := w.s
	plain := controlRecord(s)
	version := append([]byte(nil), s.Control().ChainID...)
	i := bytes.Index(plain, version) + len(version)
	if plain[i] != 0 {
		t.Fatalf("app version 0 encodes as %x", plain[i])
	}
	if s.Control().Pending(now) || s.Version(now) != 0 {
		t.Fatal("a fresh state has a pending switch")
	}
	m := s.Mark()
	s.SetUpgrade(now, 1, now+100)
	s.Rollback(m)
	if !bytes.Equal(controlRecord(s), plain) {
		t.Fatal("rollback left the switch in the control record")
	}
	s.SetUpgrade(now, 1, now+100)
	pending := controlRecord(s)
	want := codec.AppendUint(codec.AppendUint(codec.AppendUint(codec.AppendArray(nil, 3), 0), 1), now+100)
	if !bytes.Equal(pending[i:i+len(want)], want) {
		t.Fatalf("pending switch encodes as %x", pending[i:])
	}
	for _, c := range []struct {
		t       uint64
		version uint64
		pending bool
	}{{now, 0, true}, {now + 99, 0, true}, {now + 100, 1, false}, {now + 1000, 1, false}} {
		ctl := s.Control()
		if s.Version(c.t) != c.version || ctl.Pending(c.t) != c.pending {
			t.Fatalf("at %d: version %d pending %v", c.t, s.Version(c.t), ctl.Pending(c.t))
		}
	}
	got, err := restored(s, func(b []byte) []byte { return b })
	if err != nil || got.Control().Next != 1 || got.Control().At != now+100 || got.Commit() != s.Commit() {
		t.Fatalf("restore with a pending switch: %v", err)
	}
	for _, c := range []struct {
		name string
		at   int
		to   byte
	}{
		{"next skips a version", i + 2, 2},
		{"next equals the current", i + 2, 0},
	} {
		_, err := restored(s, func(b []byte) []byte { b[c.at] = c.to; return b })
		if !errors.Is(err, state.ErrRecord) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	for _, c := range []struct {
		name          string
		cur, next, at uint64
	}{
		{"a pending switch at time 0", 0, 1, 0},
		{"a next version that wraps to 0", ^uint64(0), 0, now + 100},
	} {
		v := codec.AppendUint(codec.AppendUint(codec.AppendUint(codec.AppendArray(nil, 3), c.cur), c.next), c.at)
		if _, err := restored(s, func(b []byte) []byte {
			return append(append(append([]byte(nil), b[:i]...), v...), b[i+len(want):]...)
		}); !errors.Is(err, state.ErrRecord) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	s.SetUpgrade(now+100, 2, now+200)
	if c := s.Control(); c.AppVersion != 1 || c.Next != 2 || s.Version(now+150) != 1 || s.Version(now+200) != 2 {
		t.Fatalf("a second switch after the first took effect: %+v", c)
	}
	s.Regenesis([]byte("third-chain"), 0, nil)
	if c := s.Control(); c.At != 0 || c.Next != 0 {
		t.Fatal("Regenesis kept a pending switch")
	}
}

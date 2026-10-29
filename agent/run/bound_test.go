package run

import (
	"errors"
	"slices"
	"testing"

	"github.com/crn4/writ/agent/bound"
)

type fakeRebinder struct {
	ifc    bound.Interfaces
	log    *[]string
	failed error
}

func (f *fakeRebinder) Interfaces() *bound.Interfaces { return &f.ifc }

func (f *fakeRebinder) Rebind() error {
	*f.log = append(*f.log, "rebind")
	return f.failed
}

type recorded struct {
	log     []string
	refused error
}

func (r *recorded) state(f *fakeRebinder, find func() (int, int, bool)) *boundState {
	f.log = &r.log
	return &boundState{b: f, find: find, report: func(on bool, e byte) error {
		if r.refused != nil {
			r.log = append(r.log, "refused")
			return r.refused
		}
		if on {
			r.log = append(r.log, "on", string('0'+e))
		} else {
			r.log = append(r.log, "off", string('0'+e))
		}
		return nil
	}}
}

func has(v4, v6 int) func() (int, int, bool) {
	return func() (int, int, bool) { return v4, v6, v4 != 0 || v6 != 0 }
}

func expect(t *testing.T, r *recorded, want ...string) {
	t.Helper()
	if !slices.Equal(r.log, want) {
		t.Fatalf("%v, want %v", r.log, want)
	}
	r.log = r.log[:0]
}

func TestBoundOrder(t *testing.T) {
	r := &recorded{}
	f := &fakeRebinder{}
	s := r.state(f, has(4, 4))
	if err := s.set(true); err != nil {
		t.Fatal(err)
	}
	expect(t, r, "rebind", "on", "0")
	if f.ifc.Index(false) != 4 || f.ifc.Index(true) != 4 {
		t.Fatal("not bound")
	}
	s.set(true)
	expect(t, r, "on", "0")
	if err := s.set(false); err != nil {
		t.Fatal(err)
	}
	expect(t, r, "off", "0", "rebind")
	r.refused = errors.New("the parent did not answer")
	s.set(true)
	r.log = r.log[:0]
	if err := s.set(false); err == nil {
		t.Fatal("unbound without the parent's answer")
	}
	expect(t, r, "refused")
	if f.ifc.Index(false) != 4 {
		t.Fatal("the binding was dropped before the parent removed the routes")
	}
	r.refused = nil
	f.failed = errors.New("rebind failed")
	if err := s.set(false); err == nil {
		t.Fatal("a failed rebind passed")
	}
	f.failed = nil
	r.log = r.log[:0]
	s.set(true)
	r.refused = errors.New("still routed")
	s.set(false)
	r.refused = nil
	r.log = r.log[:0]
	if err := s.refresh(); err != nil {
		t.Fatal(err)
	}
	expect(t, r, "off", "0", "rebind")
	s.refresh()
	expect(t, r)
	s.set(true)
	f.failed = errors.New("setsockopt failed")
	s.set(false)
	f.failed = nil
	r.log = r.log[:0]
	s.refresh()
	expect(t, r, "off", "0", "rebind")
	if (&boundState{}).set(true) != nil {
		t.Fatal("no rebinder")
	}
}

func TestBoundWaitsForAnInterface(t *testing.T) {
	r := &recorded{}
	f := &fakeRebinder{}
	s := r.state(f, has(0, 0))
	s.set(true)
	expect(t, r, "rebind")
	s.find = has(5, 5)
	s.refresh()
	expect(t, r, "rebind", "on", "0")
	s.find = has(0, 0)
	s.refresh()
	expect(t, r, "on", "0")
	if f.ifc.Index(false) != 5 {
		t.Fatal("the binding was dropped when the default route went away")
	}
}

func TestBoundConfirmsTheEpochItRead(t *testing.T) {
	r := &recorded{}
	f := &fakeRebinder{}
	s := r.state(f, has(4, 4))
	s.read(1, false)
	expect(t, r)
	s.read(2, true)
	expect(t, r)
	s.refresh()
	expect(t, r, "off", "1", "rebind")
	s.set(true)
	expect(t, r, "rebind", "on", "2")
	s.read(5, false)
	expect(t, r, "on", "5")
	s.read(6, true)
	s.refresh()
	expect(t, r, "on", "5")
	s.read(7, false)
	expect(t, r)
	s.set(false)
	expect(t, r, "off", "7", "rebind")
}

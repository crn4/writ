//go:build linux || darwin

package main

import (
	"errors"
	"testing"

	"github.com/crn4/writ/agent/clientroute"
)

func TestParentAcceptsOnlyTheCurrentEpoch(t *testing.T) {
	r := &parentRoutes{epoch: 6}
	for _, c := range []struct {
		name  string
		on    bool
		epoch byte
		bound bool
		want  bool
	}{
		{"current", true, 6, false, true},
		{"from before the last reload", true, 5, false, false},
		{"unchanged", true, 6, true, false},
		{"unbound now", false, 6, true, true},
		{"unbound at any epoch", false, 2, true, true},
	} {
		r.want.Bound = c.bound
		if got := r.accepts(c.on, c.epoch); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

func TestStartGoesOnOnlyWithoutTheHook(t *testing.T) {
	other := errors.New("pfctl failed")
	for _, c := range []struct {
		name string
		err  error
		want bool
	}{
		{"hook", clientroute.ErrNotHooked, true},
		{"hook twice", errors.Join(clientroute.ErrNotHooked, errors.Join(nil, clientroute.ErrNotHooked)), true},
		{"hook and a failure", errors.Join(clientroute.ErrNotHooked, other), false},
		{"failure", other, false},
		{"none", nil, false},
	} {
		if got := only(c.err, clientroute.ErrNotHooked); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

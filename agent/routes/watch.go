package routes

import (
	"errors"
	"slices"
	"sync/atomic"

	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/params"
)

var ErrUnsupported = errors.New("routes: client routes are not supported on this system yet")

type Watch struct {
	path      string
	owner     uint32
	network   params.ULA
	max       int
	supported bool
	report    func(error)
	pending   atomic.Bool
	cur       []dataplane.Choice
	gen       uint64
}

func NewWatch(path string, owner uint32, network params.ULA, max int, supported bool, report func(error)) *Watch {
	w := &Watch{path: path, owner: owner, network: network, max: max, supported: supported, report: report}
	w.pending.Store(true)
	return w
}

func (w *Watch) Wake() { w.pending.Store(true) }

func (w *Watch) Choice() ([]dataplane.Choice, uint64) {
	if !w.pending.Swap(false) {
		return w.cur, w.gen
	}
	c, err := Read(w.path, w.owner, w.network, w.max)
	if err == nil && len(c) > 0 && !w.supported {
		err = ErrUnsupported
	}
	if err != nil {
		w.report(err)
		return w.cur, w.gen
	}
	if !slices.Equal(c, w.cur) {
		w.cur = c
		w.gen++
	}
	return w.cur, w.gen
}

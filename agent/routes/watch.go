package routes

import (
	"errors"
	"slices"
	"sync/atomic"

	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/params"
)

var (
	ErrUnsupported = errors.New("routes: client routes are not supported on this system yet")
	ErrNoExit      = errors.New("routes: exit is not supported on this system")
)

type Watch struct {
	path      string
	owner     uint32
	network   params.ULA
	max       int
	supported bool
	report    func(error)
	pending   atomic.Bool
	epoch     atomic.Uint32
	cur       []dataplane.Choice
	gen       uint64
	OnRead    func(epoch byte, changed bool)
	NoExit    bool
}

func NewWatch(path string, owner uint32, network params.ULA, max int, supported bool, report func(error)) *Watch {
	w := &Watch{path: path, owner: owner, network: network, max: max, supported: supported, report: report}
	w.pending.Store(true)
	return w
}

func (w *Watch) Wake(epoch byte) {
	w.epoch.Store(uint32(epoch))
	w.pending.Store(true)
}

func (w *Watch) Choice() ([]dataplane.Choice, uint64) {
	if !w.pending.Swap(false) {
		return w.cur, w.gen
	}
	epoch := byte(w.epoch.Load())
	c, err := Read(w.path, w.owner, w.network, w.max)
	if err == nil && len(c) > 0 && !w.supported {
		err = ErrUnsupported
	}
	if err == nil && w.NoExit && dataplane.IsExit(c) {
		err = ErrNoExit
	}
	if err != nil {
		w.report(err)
		return w.cur, w.gen
	}
	changed := !slices.Equal(c, w.cur)
	if changed {
		w.cur = c
		w.gen++
	}
	if w.OnRead != nil {
		w.OnRead(epoch, changed)
	}
	return w.cur, w.gen
}

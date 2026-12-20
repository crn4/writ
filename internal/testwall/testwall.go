package testwall

import (
	"sync/atomic"
	"time"
)

type Stepping struct {
	ahead atomic.Int64
	step  atomic.Int64
}

func (w *Stepping) Now() time.Time {
	return time.Now().Add(time.Duration(w.ahead.Add(w.step.Load())))
}

func (w *Stepping) Clock() func() time.Time {
	if w == nil {
		return nil
	}
	return w.Now
}

func (w *Stepping) Step(by time.Duration) {
	if w != nil {
		w.step.Store(int64(by))
	}
}

func (w *Stepping) Renew() *Stepping {
	if w == nil {
		return nil
	}
	return &Stepping{}
}

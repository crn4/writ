package fold

import (
	"errors"

	"github.com/crn4/writ/op"
)

var (
	ErrTime     = errors.New("fold: block time before the previous block")
	errDeferred = errors.New("fold: deferred to the second pass")
)

func (f *Fold) Block(txs [][]byte, t uint64, errs []error) error {
	if t < f.last {
		return ErrTime
	}
	if f.s.Version(t) > f.known {
		return ErrUpgrade
	}
	errs = errs[:len(txs)]
	f.startBlock()
	lim := f.s.Params().Limits
	e := &f.env
	for i, tx := range txs {
		if revoke, err := op.PeekRevoke(tx); err == nil && !revoke {
			errs[i] = errDeferred
			continue
		}
		if errs[i] = e.Decode(tx, &lim); errs[i] != nil {
			continue
		}
		if !e.Op.Kind.IsRevoke() {
			errs[i] = errDeferred
			continue
		}
		errs[i] = f.Apply(e, t)
	}
	for i, tx := range txs {
		if errs[i] != errDeferred {
			continue
		}
		if errs[i] = e.Decode(tx, &lim); errs[i] == nil {
			errs[i] = f.Apply(e, t)
		}
	}
	f.last = t
	return nil
}

package follow

import (
	"context"
	"time"

	"github.com/crn4/writ/block"
)

func (p *Pinned) Climb(ctx context.Context, height int64) (bool, error) {
	if height < 1 || height > 1<<62 {
		return false, ErrBlock
	}
	p.swap()
	if err := p.trusted(ctx); err != nil {
		return false, err
	}
	from := p.f.l.Height()
	if height <= int64(from) {
		return false, nil
	}
	p.f.head = nil
	p.f.since = p.open()
	top, err := p.reach(ctx, p.f.l, Trust{Height: height}, aimOpen)
	p.f.since = 0
	moved := p.f.l.Height() > from
	if err != nil {
		if Fatal(err) {
			return moved, p.refuse(err)
		}
		return moved, err
	}
	hash, ok := top.Hash()
	if !ok {
		return moved, ErrSource
	}
	to := Trust{Height: height, Hash: hash}
	if p.disputed(ctx, &to) {
		return moved, p.refuse(ErrConflict)
	}
	p.last, p.lastTime = to, uint64(top.Time.Seconds)
	return true, nil
}

func (p *Pinned) disputed(ctx context.Context, to *Trust) bool {
	if len(p.sources) < 2 {
		return false
	}
	if p.witness > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, p.witness)
		defer cancel()
	}
	pg, err := p.sources[(p.next+1)%len(p.sources)].Through(ctx, to.Height-1, to.Height)
	if err != nil || pg.Last != to.Height || len(pg.Blocks) != 1 {
		return false
	}
	d := &pg.Blocks[0]
	if hash, ok := d.Header.Hash(); !ok || d.Header.Height != to.Height || hash == to.Hash || p.f.head == nil {
		return false
	}
	_, err = block.VerifySigned(p.f.chainID, &d.Header, &d.Commit, p.f.head)
	return err == nil
}

func (p *Pinned) SetWitness(timeout time.Duration) {
	p.witness = max(timeout, 0)
}

func (p *Pinned) Resume(t Trust) bool {
	if v := p.verdict.Load(); v.standing != Trusted || p.last.Height != 0 || t.Height < 1 || t.Height != int64(p.f.l.Height()) {
		return false
	}
	p.last, p.lastTime = t, p.f.l.Time()
	return true
}

func (p *Pinned) Until(ctx context.Context, need int64, wait, poll, ask time.Duration) (Trust, error) {
	wctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	waited := ErrBlock
	for {
		h, err := Target(wctx, p.Tips(), ask)
		if err == nil && h >= need {
			if err = p.upTo(ctx, h); err == nil && p.last.Height == int64(p.f.l.Height()) {
				return p.last, nil
			}
			if Fatal(err) {
				return Trust{}, err
			}
		}
		if err != nil && wctx.Err() == nil {
			waited = err
		}
		select {
		case <-wctx.Done():
			return Trust{}, waited
		case <-time.After(poll):
		}
	}
}

func (p *Pinned) upTo(ctx context.Context, h int64) error {
	for int64(p.f.l.Height()) < h {
		moved, err := p.Climb(ctx, h)
		if !moved {
			return err
		}
		if p.moved != nil {
			p.moved()
		}
	}
	return nil
}

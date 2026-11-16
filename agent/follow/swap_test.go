package follow

import (
	"errors"
	"testing"
	"time"
)

func TestSourcesSwap(t *testing.T) {
	c := busyChain(t)
	down := func() Through { return &source{c: c, err: errors.New("down")} }
	cases := []struct {
		name string
		run  func(t *testing.T, p *Pinned) error
	}{
		{"climb takes the new sources", func(t *testing.T, p *Pinned) error {
			if ok, err := p.Climb(ctx, c.top); ok || err == nil {
				return errors.New("climbed through sources that are down")
			}
			p.next = 2
			if err := p.SetSources([]Through{&source{c: c}}, nil); err != nil {
				return err
			}
			if err := climb(t, p, c.top); err != nil {
				return err
			}
			if p.next != 0 || len(p.sources) != 1 {
				return errors.New("the cursor is not inside the new sources")
			}
			return nil
		}},
		{"until takes the new tips", func(t *testing.T, p *Pinned) error {
			dead := &tip{err: errors.New("down")}
			if err := p.SetSources([]Through{down(), down(), down()}, tips(dead)); err != nil {
				return err
			}
			if _, err := p.Until(ctx, 0, 30*time.Millisecond, 5*time.Millisecond, time.Second); !errors.Is(err, ErrNoHeads) {
				return err
			}
			p.next = 2
			moves := 0
			p.SetMoved(func() { moves++ })
			if err := p.SetSources([]Through{&source{c: c}}, tips(tipAt(c.top))); err != nil {
				return err
			}
			got, err := p.Until(ctx, 0, time.Second, time.Millisecond, time.Second)
			if err != nil || got != c.trust(c.top) {
				return errors.Join(errors.New("not at the head"), err)
			}
			if moves == 0 {
				return errors.New("the move hook was not called")
			}
			return nil
		}},
		{"head takes the new sources", func(t *testing.T, p *Pinned) error {
			if _, err := p.Head(ctx, uint64(c.top), c.trust(c.top).Hash); err == nil {
				return errors.New("a head through sources that are down")
			}
			p.next = 1
			if err := p.SetSources([]Through{&source{c: c}}, nil); err != nil {
				return err
			}
			h, err := p.Head(ctx, uint64(c.top), c.trust(c.top).Hash)
			if err != nil || h.Height != uint64(c.top) {
				return errors.Join(errors.New("no head"), err)
			}
			return nil
		}},
		{"tips are swapped with the sources", func(t *testing.T, p *Pinned) error {
			a, b := tipAt(1), tipAt(2)
			if err := p.SetSources([]Through{down()}, tips(a)); err != nil {
				return err
			}
			if got := p.Tips(); len(got) != 1 || got[0] != Tip(a) {
				return errors.New("first tips")
			}
			if err := p.SetSources([]Through{down()}, tips(b, a)); err != nil {
				return err
			}
			if got := p.Tips(); len(got) != 2 || got[0] != Tip(b) {
				return errors.New("second tips")
			}
			return nil
		}},
		{"no sources refused", func(t *testing.T, p *Pinned) error {
			if err := p.SetSources(nil, tips(tipAt(1))); !errors.Is(err, ErrConfig) {
				return errors.New("an empty source list taken")
			}
			if len(p.sources) != 3 || p.pending.Load() != nil {
				return errors.New("the sources changed")
			}
			return nil
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := c.climber(t, c.rooted(t), down(), down(), down())
			if err := tc.run(t, p); err != nil {
				t.Fatal(err)
			}
		})
	}
}

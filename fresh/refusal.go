package fresh

type Refusal uint8

const (
	RefusedNone Refusal = iota
	RefusedLag
	RefusedHeadAge
	RefusedHeight
	RefusedReference
	RefusedTrust
)

func (r *Rule) Refusal(h *Heard, boot BootID, anchorClock uint64) Refusal {
	if r.s.Boot != boot {
		c := *r
		c.onBoot(boot)
		return c.Refusal(h, boot, anchorClock)
	}
	g := &r.s.Grant
	switch {
	case h.Time+r.p.Lag < anchorClock:
		return RefusedLag
	case h.Time > h.HeadTime+r.p.Trust:
		return RefusedHeadAge
	case !r.heightOK(h):
		return RefusedHeight
	case !r.timeOK(h, boot):
		return RefusedReference
	case g.OK && h.Height > g.Height && r.Now(h.Clock, boot, h.Time) >= g.Time+r.p.Trust:
		return RefusedTrust
	}
	return RefusedNone
}

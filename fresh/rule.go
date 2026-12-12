package fresh

import (
	"errors"
	"slices"
	"time"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/op"
)

const ruleVersion = 3

var (
	ErrRule  = errors.New("fresh: invalid rule parameters")
	ErrState = errors.New("fresh: saved rule state is damaged")
	ErrTrust = errors.New("fresh: the anchors answer past the trusting period of the last grant; a new trusted block is needed")
)

type RuleParams struct {
	TTL    uint64
	Eps    uint64
	Lag    uint64
	Window uint64
	PPM    uint64
	Trust  uint64
}

func (p RuleParams) Validate() error {
	if p.TTL < 2 || p.Lag < 1 || p.Eps < p.Lag || p.Window < p.TTL/2 || p.PPM > 10_000 || p.Trust <= p.Window {
		return ErrRule
	}
	return nil
}

func Answered(timeout time.Duration) time.Duration {
	return (timeout+time.Second-1)/time.Second*time.Second + 2*time.Second
}

type Counted struct {
	Anchor op.KeyID
	Clock  uint64
}

type Base struct {
	OK     bool
	Offset int64
	Clock  uint64
	Boot   BootID
}

type Grant struct {
	OK     bool
	Height uint64
	Time   uint64
	Base   Base
	Clock  uint64
}

type RuleState struct {
	Boot    BootID
	Counted []Counted
	Ref     Base
	Grant   Grant
}

type Heard struct {
	Anchor   op.KeyID
	Height   uint64
	HeadTime uint64
	Time     uint64
	Clock    uint64
}

type Weight struct {
	Anchor op.KeyID
	Power  uint64
}

type Rule struct {
	p          RuleParams
	s          RuleState
	freshUntil uint64
	freshBoot  BootID
	lastNonce  uint64
	nonced     bool
	failed     bool
	human      bool
}

func NewRule(p RuleParams, s RuleState) (*Rule, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &Rule{p: p, s: s}, nil
}

func (r *Rule) State() RuleState { return r.s }

func (r *Rule) Human() bool { return r.human }

func (r *Rule) Failed() bool { return r.failed }

func (r *Rule) Fresh(clock uint64, boot BootID) bool {
	return r.freshUntil > 0 && r.freshBoot == boot && clock < r.freshUntil
}

func (r *Rule) Left(clock uint64, boot BootID) uint64 {
	if !r.Fresh(clock, boot) {
		return 0
	}
	return r.freshUntil - clock
}

func (r *Rule) Scheduled(clock uint64) bool {
	return !r.nonced || clock >= r.lastNonce+r.p.TTL/2 || !r.failed && r.freshUntil > 0 && clock < r.freshUntil && clock+r.p.TTL/2 >= r.freshUntil
}

func (r *Rule) onBoot(boot BootID) {
	if r.s.Boot != boot {
		r.s.Boot, r.s.Counted, r.s.Ref = boot, nil, Base{}
	}
}

func (r *Rule) decay(b Base, clock uint64) int64 {
	if clock <= b.Clock {
		return 0
	}
	return int64((clock - b.Clock) * r.p.PPM / 1_000_000)
}

func (r *Rule) score(clock uint64) int64 {
	return r.s.Ref.Offset - r.decay(r.s.Ref, clock)
}

func offset(t, clock uint64) int64 {
	return int64(t) - int64(clock)
}

func (r *Rule) Granted(boot BootID) bool { return r.granted(boot) }

func (r *Rule) granted(boot BootID) bool {
	return r.s.Grant.OK && r.s.Grant.Base.Boot == boot && r.s.Grant.Base.OK
}

func (r *Rule) Now(clock uint64, boot BootID, pulse uint64) uint64 {
	if !r.granted(boot) {
		return pulse
	}
	b := r.s.Grant.Base
	now := b.Offset + int64(clock) + r.decay(b, clock)
	return uint64(max(now, 0))
}

func (r *Rule) heightOK(h *Heard) bool {
	g := &r.s.Grant
	return !g.OK || h.Height > g.Height || h.Height == g.Height && (h.Time > g.Time || h.Time == g.Time && g.Base.Boot == r.s.Boot)
}

func (r *Rule) timeOK(h *Heard, boot BootID) bool {
	if !r.s.Ref.OK || r.s.Ref.Boot != boot {
		return true
	}
	return offset(h.Time, h.Clock)+int64(r.p.Eps) >= r.score(h.Clock)
}

func (r *Rule) Answer(h *Heard, boot BootID, anchorClock uint64) bool {
	r.onBoot(boot)
	if h.Time+r.p.Lag < anchorClock || h.Time > h.HeadTime+r.p.Trust || !r.heightOK(h) || !r.timeOK(h, boot) {
		return false
	}
	g := &r.s.Grant
	if g.OK && h.Height > g.Height && r.Now(h.Clock, boot, h.Time) >= g.Time+r.p.Trust {
		r.human = true
		return false
	}
	if o := offset(h.Time, h.Clock); !r.s.Ref.OK || r.s.Ref.Boot != boot || o >= r.score(h.Clock) {
		r.s.Ref = Base{OK: true, Offset: o, Clock: h.Clock, Boot: boot}
	}
	i := slices.IndexFunc(r.s.Counted, func(c Counted) bool { return c.Anchor == h.Anchor })
	if i < 0 {
		r.s.Counted = append(r.s.Counted, Counted{Anchor: h.Anchor, Clock: h.Clock})
	} else {
		r.s.Counted[i].Clock = h.Clock
	}
	return true
}

func (r *Rule) Covered(clock uint64, set []Weight) bool {
	var total, got uint64
	for _, w := range set {
		total += w.Power
		for _, c := range r.s.Counted {
			if c.Anchor == w.Anchor && c.Clock+r.p.Window >= clock {
				got += w.Power
				break
			}
		}
	}
	return OverThird(got, total)
}

func OverThird(got, total uint64) bool { return total > 0 && 3*got > total }

func (r *Rule) Round(nonce uint64, boot BootID, set []Weight, newest *Heard) bool {
	r.onBoot(boot)
	r.lastNonce, r.nonced = nonce, true
	if newest == nil || !r.Covered(nonce, set) {
		r.failed = true
		return false
	}
	r.failed = false
	r.s.Grant = Grant{OK: true, Height: newest.Height, Time: newest.Time, Base: r.s.Ref, Clock: nonce}
	r.freshUntil, r.freshBoot = nonce+r.p.TTL, boot
	return true
}

func (s *RuleState) Append(dst []byte) []byte {
	dst = codec.AppendArray(dst, 5)
	dst = codec.AppendUint(dst, ruleVersion)
	dst = codec.AppendBytes(dst, s.Boot[:])
	dst = codec.AppendArray(dst, uint64(len(s.Counted)))
	for _, c := range s.Counted {
		dst = codec.AppendArray(dst, 2)
		dst = codec.AppendBytes(dst, c.Anchor[:])
		dst = codec.AppendUint(dst, c.Clock)
	}
	dst = appendBase(dst, &s.Ref)
	dst = codec.AppendArray(dst, 5)
	dst = codec.AppendBool(dst, s.Grant.OK)
	dst = codec.AppendUint(dst, s.Grant.Height)
	dst = codec.AppendUint(dst, s.Grant.Time)
	dst = appendBase(dst, &s.Grant.Base)
	return codec.AppendUint(dst, s.Grant.Clock)
}

func appendBase(dst []byte, b *Base) []byte {
	dst = codec.AppendArray(dst, 5)
	dst = codec.AppendBool(dst, b.OK)
	dst = codec.AppendBool(dst, b.Offset < 0)
	dst = codec.AppendUint(dst, uint64(abs64(b.Offset)))
	dst = codec.AppendUint(dst, b.Clock)
	return codec.AppendBytes(dst, b.Boot[:])
}

func abs64(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}

func decodeBase(d *codec.Decoder, b *Base) error {
	if d.ArrayOf(5) != nil {
		return ErrState
	}
	var err error
	if b.OK, err = d.Bool(); err != nil {
		return ErrState
	}
	neg, err := d.Bool()
	if err != nil {
		return ErrState
	}
	mag, err := d.Uint()
	if err != nil || mag > 1<<62 || neg && mag == 0 {
		return ErrState
	}
	b.Offset = int64(mag)
	if neg {
		b.Offset = -b.Offset
	}
	if b.Clock, err = d.Uint(); err != nil || d.FixedBytes(b.Boot[:]) != nil {
		return ErrState
	}
	return nil
}

func DecodeRuleState(b []byte) (RuleState, error) {
	var s RuleState
	d := codec.NewDecoder(b)
	if d.ArrayOf(5) != nil {
		return RuleState{}, ErrState
	}
	if v, err := d.Uint(); err != nil || v != ruleVersion {
		return RuleState{}, ErrState
	}
	if d.FixedBytes(s.Boot[:]) != nil {
		return RuleState{}, ErrState
	}
	n, err := d.Array()
	if err != nil || n > MaxSigners {
		return RuleState{}, ErrState
	}
	if n > 0 {
		s.Counted = make([]Counted, n)
	}
	for i := range s.Counted {
		c := &s.Counted[i]
		if d.ArrayOf(2) != nil || d.FixedBytes(c.Anchor[:]) != nil {
			return RuleState{}, ErrState
		}
		if c.Clock, err = d.Uint(); err != nil {
			return RuleState{}, ErrState
		}
	}
	if decodeBase(&d, &s.Ref) != nil || d.ArrayOf(5) != nil {
		return RuleState{}, ErrState
	}
	g := &s.Grant
	if g.OK, err = d.Bool(); err != nil {
		return RuleState{}, ErrState
	}
	if g.Height, err = d.Uint(); err != nil {
		return RuleState{}, ErrState
	}
	if g.Time, err = d.Uint(); err != nil || decodeBase(&d, &g.Base) != nil {
		return RuleState{}, ErrState
	}
	if g.Clock, err = d.Uint(); err != nil || d.Done() != nil {
		return RuleState{}, ErrState
	}
	return s, nil
}

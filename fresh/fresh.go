package fresh

import (
	"errors"

	"github.com/crn4/writ/codec"
)

const savedVersion = 1

var (
	ErrParams = errors.New("fresh: slack must be below TTL/2")
	ErrSaved  = errors.New("fresh: saved round is damaged")
)

type BootID [16]byte

type Params struct {
	TTL   uint64
	Slack uint64
}

func (p Params) Validate() error {
	if p.TTL < 2 || p.Slack >= p.TTL/2 {
		return ErrParams
	}
	return nil
}

type Head struct {
	Height uint64
	Time   uint64
}

type Saved struct {
	OK      bool
	Head    Head
	Clock   uint64
	Boot    BootID
	Checked bool
}

type Node struct {
	p          Params
	saved      Saved
	freshUntil uint64
	freshBoot  BootID
	lastNonce  uint64
	nonced     bool
	failed     bool
}

func New(p Params, saved Saved) (*Node, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &Node{p: p, saved: saved}, nil
}

func (n *Node) Saved() Saved { return n.saved }

func (n *Node) Fresh(clock uint64, boot BootID) bool {
	return n.freshUntil > 0 && n.freshBoot == boot && clock < n.freshUntil
}

func (n *Node) Due(clock uint64) bool { return n.failed || n.Scheduled(clock) }

func (n *Node) Scheduled(clock uint64) bool { return !n.nonced || clock >= n.lastNonce+n.p.TTL/2 }

func (n *Node) Failed() bool { return n.failed }

func (n *Node) sameClock(boot BootID) bool {
	return n.saved.OK && n.saved.Boot == boot
}

func (n *Node) timeOK(h Head, clock uint64, boot BootID) bool {
	if !n.sameClock(boot) {
		return true
	}
	if clock < n.saved.Clock {
		return false
	}
	return h.Time+n.p.Slack >= n.saved.Head.Time+(clock-n.saved.Clock)
}

func (n *Node) wallOK(h Head, wall uint64) bool {
	return (!n.saved.OK || n.saved.Checked && h.Time >= n.saved.Head.Time) && h.Time+n.p.Slack >= wall
}

func (n *Node) Round(h Head, quorum bool, clock uint64, boot BootID, wall uint64) bool {
	n.lastNonce, n.nonced = clock, true
	pass := quorum && (!n.saved.OK || h.Height > n.saved.Head.Height) && n.timeOK(h, clock, boot)
	n.failed = !pass
	if !pass {
		return false
	}
	same := n.sameClock(boot)
	replaces := !same || clock >= n.saved.Clock+n.p.TTL/2
	grants := same && (replaces || n.saved.Checked) || !same && n.wallOK(h, wall)
	if replaces {
		n.saved = Saved{OK: true, Head: h, Clock: clock, Boot: boot, Checked: same}
	}
	if grants {
		n.freshUntil, n.freshBoot = clock+n.p.TTL, boot
	}
	return true
}

func (s *Saved) Append(dst []byte) []byte {
	dst = codec.AppendArray(dst, 6)
	dst = codec.AppendUint(dst, savedVersion)
	dst = codec.AppendUint(dst, s.Head.Height)
	dst = codec.AppendUint(dst, s.Head.Time)
	dst = codec.AppendUint(dst, s.Clock)
	dst = codec.AppendBytes(dst, s.Boot[:])
	return codec.AppendBool(dst, s.Checked)
}

func DecodeSaved(b []byte) (Saved, error) {
	d := codec.NewDecoder(b)
	s := Saved{OK: true}
	if err := d.ArrayOf(6); err != nil {
		return Saved{}, ErrSaved
	}
	v, err := d.Uint()
	if err != nil || v != savedVersion {
		return Saved{}, ErrSaved
	}
	if s.Head.Height, err = d.Uint(); err != nil || s.Head.Height == 0 {
		return Saved{}, ErrSaved
	}
	if s.Head.Time, err = d.Uint(); err != nil {
		return Saved{}, ErrSaved
	}
	if s.Clock, err = d.Uint(); err != nil {
		return Saved{}, ErrSaved
	}
	if err := d.FixedBytes(s.Boot[:]); err != nil {
		return Saved{}, ErrSaved
	}
	if s.Checked, err = d.Bool(); err != nil {
		return Saved{}, ErrSaved
	}
	if d.Done() != nil {
		return Saved{}, ErrSaved
	}
	return s, nil
}

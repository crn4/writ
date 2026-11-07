package fresh

import (
	"errors"

	"github.com/crn4/writ/codec"
)

const (
	savedVersion1 = 1
	savedVersion  = 2
)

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
	Wall    bool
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

func (n *Node) Left(clock uint64, boot BootID) uint64 {
	if !n.Fresh(clock, boot) {
		return 0
	}
	return n.freshUntil - clock
}

func (n *Node) Due(clock uint64) bool { return n.failed || n.Scheduled(clock) }

func (n *Node) Scheduled(clock uint64) bool {
	return !n.nonced || clock >= n.lastNonce+n.p.TTL/2 || !n.failed && n.freshUntil > 0 && clock < n.freshUntil && clock+n.p.TTL/2 >= n.freshUntil
}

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

func (n *Node) heightOK(h Head, boot BootID) bool {
	return !n.saved.OK || h.Height > n.saved.Head.Height || h == n.saved.Head && n.sameClock(boot)
}

func (n *Node) wallOK(h Head, wall uint64) bool {
	return (!n.saved.OK || h.Time >= n.saved.Head.Time) && h.Time+n.p.Slack >= wall
}

func (n *Node) Round(h Head, quorum bool, clock uint64, boot BootID, wall uint64) bool {
	n.lastNonce, n.nonced = clock, true
	pass := quorum && n.heightOK(h, boot) && n.timeOK(h, clock, boot)
	n.failed = !pass
	if !pass {
		return false
	}
	same := n.sameClock(boot)
	replaces := !same || clock >= n.saved.Clock+n.p.TTL/2
	first := !same && (!n.saved.OK || n.saved.Checked)
	byWall := (first || same && !n.saved.Checked && n.saved.Wall) && n.wallOK(h, wall)
	grants := same && (replaces || n.saved.Checked) || byWall
	until := clock + n.p.TTL
	if same && !replaces && (!n.saved.Checked || h == n.saved.Head) {
		until = n.saved.Clock + n.p.TTL
	}
	if replaces {
		n.saved = Saved{OK: true, Head: h, Clock: clock, Boot: boot, Checked: same, Wall: first}
	}
	if grants {
		n.freshUntil, n.freshBoot = until, boot
	} else {
		n.failed = !n.saved.Checked
	}
	return true
}

func (s *Saved) Append(dst []byte) []byte {
	dst = codec.AppendArray(dst, 7)
	dst = codec.AppendUint(dst, savedVersion)
	dst = codec.AppendUint(dst, s.Head.Height)
	dst = codec.AppendUint(dst, s.Head.Time)
	dst = codec.AppendUint(dst, s.Clock)
	dst = codec.AppendBytes(dst, s.Boot[:])
	dst = codec.AppendBool(dst, s.Checked)
	return codec.AppendBool(dst, s.Wall)
}

func DecodeSaved(b []byte) (Saved, error) {
	if s, err := decodeSaved(b, 7, savedVersion); err == nil {
		return s, nil
	}
	return decodeSaved(b, 6, savedVersion1)
}

func decodeSaved(b []byte, fields int, version uint64) (Saved, error) {
	d := codec.NewDecoder(b)
	s := Saved{OK: true}
	if err := d.ArrayOf(fields); err != nil {
		return Saved{}, ErrSaved
	}
	v, err := d.Uint()
	if err != nil || v != version {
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
	if version == savedVersion {
		if s.Wall, err = d.Bool(); err != nil {
			return Saved{}, ErrSaved
		}
	}
	if d.Done() != nil {
		return Saved{}, ErrSaved
	}
	return s, nil
}

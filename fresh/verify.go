package fresh

import (
	"slices"

	"github.com/crn4/writ/sig"
)

type Signer struct {
	Anchor Anchor
	Power  uint64
}

type stamp struct {
	t     uint64
	power uint64
}

func PulseTime(chainID []byte, p *Pulse, set []Signer) (uint64, bool) {
	var total uint64
	for _, s := range set {
		total += s.Power
	}
	if total == 0 {
		return 0, false
	}
	stamps := make([]stamp, 0, len(p.Sigs))
	var msg []byte
	for i := range p.Sigs {
		s := &p.Sigs[i]
		j := slices.IndexFunc(set, func(x Signer) bool { return x.Anchor.ID == s.Anchor })
		if j < 0 {
			continue
		}
		msg = AppendPulseMessage(msg[:0], chainID, p.Height, &p.Hash, s.Time)
		if !set[j].Anchor.Key.Verify(msg, &s.Sig) {
			continue
		}
		stamps = append(stamps, stamp{t: s.Time, power: set[j].Power})
	}
	slices.SortFunc(stamps, func(a, b stamp) int {
		switch {
		case a.t > b.t:
			return -1
		case a.t < b.t:
			return 1
		}
		return 0
	})
	var acc uint64
	for _, s := range stamps {
		acc += s.power
		if 3*acc > 2*total {
			return s.t, true
		}
	}
	return 0, false
}

func VerifyAnswer(chainID []byte, nonce *Nonce, a *Answer, key *sig.PublicKey) bool {
	d := a.Pulse.Digest()
	return key.Verify(AppendAnswerMessage(nil, chainID, nonce, &d, a.Clock), &a.Sig)
}

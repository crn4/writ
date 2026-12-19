package state

func AnchorsSound(anchors []Anchor, freshness func(KID) bool, version uint64) bool {
	if len(anchors) == 0 {
		return false
	}
	for i := range anchors {
		a := &anchors[i]
		addressed := a.Endpoint.Port != 0
		if !freshness(a.Freshness) || addressed && version < 1 {
			return false
		}
		for j := range anchors[:i] {
			b := &anchors[j]
			if b.Validator == a.Validator || b.Freshness == a.Freshness || addressed && b.Endpoint.Port != 0 && a.Endpoint.Clashes(&b.Endpoint) {
				return false
			}
		}
	}
	return true
}

func (s *State) freshnessKey(k KID) bool {
	return uint32(k) < uint32(len(s.keys)) && s.keys[k].Role == RoleFreshness
}

package member

func (b *Book) Joined() []Joined {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []Joined
	for _, p := range b.peers {
		if p.joined {
			out = append(out, Joined{ID: p.target.ID, At: p.at, Cookie: p.cookie})
		}
	}
	return out
}

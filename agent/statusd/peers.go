package statusd

import (
	"cmp"
	"slices"
	"strings"
	"time"
)

const (
	Online  = "online"
	Offline = "offline"
	Never   = "never"
)

func Judge(peers []Peer, now time.Time, online time.Duration) {
	for i := range peers {
		peers[i].State = stateOf(peers[i].Handshake, now, online)
	}
	slices.SortStableFunc(peers, order)
}

func stateOf(handshake int64, now time.Time, online time.Duration) string {
	switch {
	case handshake == 0:
		return Never
	case now.Unix()-handshake < int64(online/time.Second):
		return Online
	default:
		return Offline
	}
}

func rank(state string) int {
	switch state {
	case Online:
		return 0
	case Offline:
		return 1
	default:
		return 2
	}
}

func order(a, b Peer) int {
	return cmp.Or(cmp.Compare(rank(a.State), rank(b.State)), cmp.Compare(b.Handshake, a.Handshake), strings.Compare(a.Name, b.Name), strings.Compare(a.IPv6, b.IPv6))
}

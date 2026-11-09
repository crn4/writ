package peerview

import (
	"bytes"
	"encoding/base64"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/crn4/writ/agent/statusd"
	"github.com/crn4/writ/agent/tunnel"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/dns"
	"github.com/crn4/writ/relay"
)

type Peer struct {
	wg     [32]byte
	status statusd.Peer
}

type View struct {
	Name, IPv6, IPv4 string
	Protocol         uint64
	peers            []Peer
	short            []abbrev
}

type abbrev struct {
	key, name string
}

type named struct {
	v6   [16]byte
	name string
}

func Addrs(v6 [16]byte, has4 bool, v4 [4]byte) (string, string) {
	if !has4 {
		return netip.AddrFrom16(v6).String(), ""
	}
	return netip.AddrFrom16(v6).String(), netip.AddrFrom4(v4).String()
}

func New(c *dataplane.Config, table *dns.Table, protocol uint64) *View {
	var names []named
	for name, v6 := range table.Names() {
		names = append(names, named{v6, name})
	}
	return newView(c, names, protocol)
}

func newView(c *dataplane.Config, names []named, protocol uint64) *View {
	slices.SortFunc(names, func(a, b named) int { return bytes.Compare(a.v6[:], b.v6[:]) })
	v := &View{Name: nameOf(names, c.IPv6), Protocol: protocol, peers: make([]Peer, len(c.Peers))}
	v.IPv6, v.IPv4 = Addrs(c.IPv6, c.HasIPv4, c.IPv4)
	for i := range c.Peers {
		p := &c.Peers[i]
		v.peers[i] = Peer{wg: p.WireGuard, status: statusd.Peer{Name: nameOf(names, p.IPv6)}}
		v.peers[i].status.IPv6, v.peers[i].status.IPv4 = Addrs(p.IPv6, p.HasIPv4, p.IPv4)
	}
	slices.SortFunc(v.peers, func(a, b Peer) int { return bytes.Compare(a.wg[:], b.wg[:]) })
	v.short = abbreviate(v.peers)
	return v
}

func abbreviate(peers []Peer) []abbrev {
	out := make([]abbrev, 0, len(peers))
	for i := range peers {
		k := base64.StdEncoding.EncodeToString(peers[i].wg[:])
		out = append(out, abbrev{key: "peer(" + k[:4] + "…" + k[39:43] + ")", name: "peer(" + peers[i].status.Name + ")"})
	}
	slices.SortFunc(out, func(a, b abbrev) int { return strings.Compare(a.key, b.key) })
	kept := out[:0]
	for i := range out {
		if out[i].name == "peer()" || i > 0 && out[i-1].key == out[i].key || i+1 < len(out) && out[i+1].key == out[i].key {
			continue
		}
		kept = append(kept, out[i])
	}
	return kept
}

func nameOf(names []named, v6 [16]byte) string {
	if i, ok := slices.BinarySearchFunc(names, v6, func(n named, k [16]byte) int { return bytes.Compare(n.v6[:], k[:]) }); ok {
		return names[i].name
	}
	return ""
}

func (v *View) Peers(stats []tunnel.Stat, now time.Time, online time.Duration) []statusd.Peer {
	out := make([]statusd.Peer, len(v.peers))
	for i := range v.peers {
		out[i] = v.peers[i].status
	}
	for i := range stats {
		j, ok := slices.BinarySearchFunc(v.peers, stats[i].WireGuard, func(p Peer, k [32]byte) int { return bytes.Compare(p.wg[:], k[:]) })
		if !ok {
			continue
		}
		if !stats[i].Last.IsZero() {
			out[j].Handshake = stats[i].Last.Unix()
		}
		out[j].Relayed = strings.HasPrefix(stats[i].Endpoint, relay.TargetPrefix)
	}
	statusd.Judge(out, now, online)
	return out
}

func (v *View) Named(line string) string {
	if !strings.Contains(line, "peer(") {
		return line
	}
	for i := range v.short {
		line = strings.ReplaceAll(line, v.short[i].key, v.short[i].name)
	}
	return line
}

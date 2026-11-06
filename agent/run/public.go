package run

import (
	"bytes"
	"net"
	"net/netip"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/crn4/writ/agent/statusd"
	"github.com/crn4/writ/agent/tunnel"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/dns"
	"github.com/crn4/writ/relay"
)

type viewPeer struct {
	wg   [32]byte
	peer statusd.Peer
}

type view struct {
	name, v6, v4 string
	peers        []viewPeer
}

func addrs(v6 [16]byte, has4 bool, v4 [4]byte) (string, string) {
	if !has4 {
		return netip.AddrFrom16(v6).String(), ""
	}
	return netip.AddrFrom16(v6).String(), netip.AddrFrom4(v4).String()
}

type named struct {
	v6   [16]byte
	name string
}

func nameOf(names []named, v6 [16]byte) string {
	if i, ok := slices.BinarySearchFunc(names, v6, func(n named, k [16]byte) int { return bytes.Compare(n.v6[:], k[:]) }); ok {
		return names[i].name
	}
	return ""
}

func newView(c *dataplane.Config, table *dns.Table) *view {
	var names []named
	for name, v6 := range table.Names() {
		names = append(names, named{v6, name})
	}
	slices.SortFunc(names, func(a, b named) int { return bytes.Compare(a.v6[:], b.v6[:]) })
	v := &view{name: nameOf(names, c.IPv6), peers: make([]viewPeer, len(c.Peers))}
	v.v6, v.v4 = addrs(c.IPv6, c.HasIPv4, c.IPv4)
	for i := range c.Peers {
		p := &c.Peers[i]
		v.peers[i] = viewPeer{wg: p.WireGuard, peer: statusd.Peer{Name: nameOf(names, p.IPv6)}}
		v.peers[i].peer.IPv6, v.peers[i].peer.IPv4 = addrs(p.IPv6, p.HasIPv4, p.IPv4)
	}
	slices.SortFunc(v.peers, func(a, b viewPeer) int { return bytes.Compare(a.wg[:], b.wg[:]) })
	return v
}

func (a *Agent) setView(c *dataplane.Config, names *dns.Table) { a.view.Store(newView(c, names)) }

func (a *Agent) Public() statusd.Status {
	st := a.d.Status()
	out := statusd.Status{Version: version(), Network: a.network, Fresh: st.Fresh, FreshLeft: int64(a.gate.Left().Seconds()), Up: st.Up,
		Height: st.Height, DNS: a.publicDNS(), Error: st.Err}
	if at, ok := a.gate.LastRound(); !at.IsZero() {
		out.LastRound, out.RoundOK = at.Unix(), ok
	}
	v := a.view.Load()
	if v == nil {
		return out
	}
	out.Name, out.IPv6, out.IPv4 = v.name, v.v6, v.v4
	if !st.Up {
		return out
	}
	stats, err := a.tun.Stats(nil)
	if err != nil {
		a.log.Warn("peer statistics", "err", err)
	}
	out.Peers = peerStatus(v.peers, stats)
	return out
}

type dnsSeen struct {
	at    time.Time
	state string
}

func (a *Agent) publicDNS() string {
	if s := a.dnsSeen.Load(); s != nil && time.Since(s.at) < time.Duration(a.cfg.DNS.Refresh) {
		return s.state
	}
	s := &dnsSeen{at: time.Now(), state: a.dnsState()}
	a.dnsSeen.Store(s)
	return s.state
}

func peerStatus(peers []viewPeer, stats []tunnel.Stat) []statusd.Peer {
	out := make([]statusd.Peer, len(peers))
	for i := range peers {
		out[i] = peers[i].peer
	}
	for i := range stats {
		j, ok := slices.BinarySearchFunc(peers, stats[i].WireGuard, func(p viewPeer, k [32]byte) int { return bytes.Compare(p.wg[:], k[:]) })
		if !ok {
			continue
		}
		if !stats[i].Last.IsZero() {
			out[j].Handshake = stats[i].Last.Unix()
		}
		out[j].Relayed = strings.HasPrefix(stats[i].Endpoint, relay.TargetPrefix)
	}
	slices.SortStableFunc(out, func(a, b statusd.Peer) int { return strings.Compare(a.Name, b.Name) })
	return out
}

func (a *Agent) ServeStatus(l net.Listener) error {
	sc := &a.cfg.Status
	s, err := statusd.New(l, a, statusd.Config{Timeout: time.Duration(sc.Timeout), Clients: sc.MaxClients, Refresh: time.Duration(sc.Refresh)}, a.log)
	if err != nil {
		return err
	}
	a.status = s
	return nil
}

var version = sync.OnceValue(func() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	rev, dirty := "", false
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value[:min(len(s.Value), 12)]
		case "vcs.modified":
			dirty = s.Value == "true"
		}
	}
	switch {
	case rev == "":
		return info.Main.Version
	case dirty:
		return rev + "+dirty"
	}
	return rev
})

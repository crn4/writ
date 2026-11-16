package anchor

import (
	"context"
	"encoding/hex"
	"errors"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"time"

	abcicli "github.com/cometbft/cometbft/abci/client"
	abci "github.com/cometbft/cometbft/abci/types"
	cmtsync "github.com/cometbft/cometbft/libs/sync"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

const (
	filterAddr = "/p2p/filter/addr/"
	filterID   = "/p2p/filter/id/"
)

var ErrPeer = errors.New("anchor: a peer is not ID@IP:PORT with a lower-case hex node ID and an IP literal")

type nodeID [20]byte

type configPeer struct {
	id   nodeID
	addr netip.AddrPort
}

func parsePeer(p string) (configPeer, error) {
	id, host, ok := strings.Cut(p, "@")
	var out configPeer
	if !ok || len(id) != 2*len(out.id) || strings.ToLower(id) != id {
		return out, ErrPeer
	}
	if _, err := hex.Decode(out.id[:], []byte(id)); err != nil {
		return out, ErrPeer
	}
	ap, err := netip.ParseAddrPort(host)
	if err != nil || ap.Addr().Zone() != "" || ap.Port() == 0 || ap.Addr().Is4In6() {
		return out, ErrPeer
	}
	out.addr = ap
	return out, nil
}

func parsePeers(peers []string) ([]configPeer, error) {
	out := make([]configPeer, 0, len(peers))
	for _, p := range peers {
		c, err := parsePeer(p)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

type allowlist struct {
	ips  []netip.Addr
	ids  []nodeID
	ends []op.Endpoint
}

func (l *allowlist) admitsIP(ip netip.Addr) bool { return l != nil && slices.Contains(l.ips, ip) }

func (l *allowlist) admitsID(id nodeID) bool { return l != nil && slices.Contains(l.ids, id) }

func addrOf(a op.Address) netip.Addr {
	if a.Size == 4 {
		return netip.AddrFrom4([4]byte(a.Addr[:4]))
	}
	return netip.AddrFrom16(a.Addr)
}

func endpointsOf(set []state.Anchor) []op.Endpoint {
	var out []op.Endpoint
	for _, a := range set {
		if a.Endpoint.Port != 0 {
			out = append(out, a.Endpoint)
		}
	}
	return out
}

func buildAllowlist(peers []configPeer, prev, cur []op.Endpoint) *allowlist {
	l := &allowlist{}
	for _, e := range slices.Concat(cur, prev) {
		if !slices.Contains(l.ends, e) {
			l.ends = append(l.ends, e)
		}
	}
	add := func(ip netip.Addr, id nodeID) {
		if !slices.Contains(l.ips, ip) {
			l.ips = append(l.ips, ip)
		}
		if !slices.Contains(l.ids, id) {
			l.ids = append(l.ids, id)
		}
	}
	for _, e := range l.ends {
		add(addrOf(e.Addr), e.NodeID)
	}
	for _, p := range peers {
		add(p.addr.Addr().Unmap(), p.id)
	}
	return l
}

func (a *App) markPeers(prev, cur []op.Endpoint) {
	next := buildAllowlist(a.peers, prev, cur)
	if old := a.allow.Load(); old != nil && slices.Equal(old.ips, next.ips) && slices.Equal(old.ids, next.ids) && slices.Equal(old.ends, next.ends) {
		return
	}
	a.allow.Store(next)
}

func (a *App) admits(path string) bool {
	if rest, ok := strings.CutPrefix(path, filterAddr); ok {
		ap, err := netip.ParseAddrPort(rest)
		if err != nil {
			return false
		}
		ip := ap.Addr().Unmap()
		return a.allow.Load().admitsIP(ip) || a.intros.admits(a.clock(), func(l *allowlist) bool { return l.admitsIP(ip) })
	}
	if rest, ok := strings.CutPrefix(path, filterID); ok {
		var id nodeID
		if len(rest) != 2*len(id) {
			return false
		}
		if _, err := hex.Decode(id[:], []byte(rest)); err != nil {
			return false
		}
		return a.allow.Load().admitsID(id) || a.intros.admits(a.clock(), func(l *allowlist) bool { return l.admitsID(id) })
	}
	return false
}

func (a *App) Query(_ context.Context, req *abci.RequestQuery) (*abci.ResponseQuery, error) {
	if strings.HasPrefix(req.Path, filterAddr) || strings.HasPrefix(req.Path, filterID) {
		if a.admits(req.Path) {
			return &abci.ResponseQuery{}, nil
		}
		return &abci.ResponseQuery{Code: codeError, Codespace: codespace, Log: "anchor: not an anchor of the set or a peer"}, nil
	}
	return &abci.ResponseQuery{Code: codeError, Codespace: codespace, Log: "anchor: no queries"}, nil
}

type appConns struct {
	mtx *cmtsync.Mutex
	app *App
}

func newAppConns(app *App) *appConns { return &appConns{mtx: new(cmtsync.Mutex), app: app} }

func (c *appConns) NewABCIClient() (abcicli.Client, error) {
	return &unlockedQuery{Client: abcicli.NewLocalClient(c.mtx, c.app), app: c.app}, nil
}

type unlockedQuery struct {
	abcicli.Client
	app *App
}

func (q *unlockedQuery) Query(ctx context.Context, req *abci.RequestQuery) (*abci.ResponseQuery, error) {
	return q.app.Query(ctx, req)
}

func jitter(period time.Duration, r *rand.Rand) time.Duration {
	return time.Duration(r.Int64N(int64(period/3) + 1))
}

func dialTargets(l *allowlist, self nodeID) []string {
	if l == nil {
		return nil
	}
	out := make([]string, 0, len(l.ends))
	for _, e := range l.ends {
		if e.NodeID != self {
			out = append(out, hex.EncodeToString(e.NodeID[:])+"@"+netip.AddrPortFrom(addrOf(e.Addr), e.P2PPort).String())
		}
	}
	return out
}

func pulseTargets(config []string, l *allowlist, self nodeID) []string {
	out := slices.Clone(config)
	if l == nil {
		return out
	}
	for _, e := range l.ends {
		u := "https://" + netip.AddrPortFrom(addrOf(e.Addr), e.Port).String()
		if e.NodeID != self && !slices.Contains(out, u) {
			out = append(out, u)
		}
	}
	return out
}

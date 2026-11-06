package run

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"sync"

	"github.com/crn4/writ/agent/netwatch"
	"github.com/crn4/writ/filter"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
)

var errUnreadable = errors.New("gateway: an interface address that is not a prefix")

type forwarder interface {
	PrepareForward(fw *filter.Forward)
	SetForward(fw *filter.Forward)
}

type gateway struct {
	mu      sync.Mutex
	network params.ULA
	skip    string
	tun     forwarder
	routes  []op.Prefix
	v4only  bool
	log     *slog.Logger
	host    func(skip string) ([]netip.Addr, []op.Prefix, error)
}

func toPrefix(p netip.Prefix) op.Prefix {
	p = p.Masked()
	a := p.Addr()
	if a.Is4() {
		b := a.As4()
		var o op.Prefix
		copy(o.Addr[:], b[:])
		o.Size, o.Bits = 4, uint8(p.Bits())
		return o
	}
	return op.Prefix{Addr: a.As16(), Size: 16, Bits: uint8(p.Bits())}
}

func hostNets(skip string) ([]netip.Addr, []op.Prefix, error) {
	ifcs, err := net.Interfaces()
	if err != nil {
		return nil, nil, err
	}
	var locals []netip.Addr
	var connected []op.Prefix
	for _, ifc := range ifcs {
		if ifc.Name == skip {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			return nil, nil, err
		}
		for _, a := range addrs {
			n, ok := a.(*net.IPNet)
			if !ok {
				return nil, nil, errUnreadable
			}
			p, err := netip.ParsePrefix(n.String())
			if err != nil {
				return nil, nil, err
			}
			addr := p.Addr().Unmap()
			locals = append(locals, addr)
			connected = append(connected, toPrefix(netip.PrefixFrom(addr, p.Bits())))
		}
	}
	return locals, connected, nil
}

func (g *gateway) setRoutes(routes []op.Prefix) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.routes = routes
	if g.v4only {
		g.routes = ipv4Only(routes)
		if len(g.routes) < len(routes) {
			g.log.Warn("gateway: IPv6 Routes are not forwarded on macOS", "skipped", len(routes)-len(g.routes))
		}
	}
	g.tun.PrepareForward(g.build())
}

func ipv4Only(routes []op.Prefix) []op.Prefix {
	out := make([]op.Prefix, 0, len(routes))
	for _, r := range routes {
		if r.Size == 4 {
			out = append(out, r)
		}
	}
	return out
}

func (g *gateway) refresh() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.tun.SetForward(g.build())
}

func (g *gateway) build() *filter.Forward {
	locals, connected, err := g.host(g.skip)
	var fw *filter.Forward
	if err == nil {
		fw, err = filter.NewForward(g.network, locals, connected, g.routes)
	}
	if err != nil {
		g.log.Warn("gateway: forwarding off", "err", err)
	}
	return fw
}

func (g *gateway) watch(ctx context.Context) {
	changes, err := netwatch.Watch(ctx)
	if err != nil {
		g.log.Warn("gateway: interface changes not watched", "err", err)
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-changes:
			g.refresh()
		}
	}
}

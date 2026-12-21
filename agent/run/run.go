package run

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/crn4/writ/agent/bound"
	"github.com/crn4/writ/agent/chain"
	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/control"
	"github.com/crn4/writ/agent/daemon"
	"github.com/crn4/writ/agent/dnsd"
	"github.com/crn4/writ/agent/keys"
	"github.com/crn4/writ/agent/members"
	"github.com/crn4/writ/agent/netwatch"
	"github.com/crn4/writ/agent/nodeplan"
	"github.com/crn4/writ/agent/peerview"
	"github.com/crn4/writ/agent/reach"
	"github.com/crn4/writ/agent/reflex"
	"github.com/crn4/writ/agent/routes"
	"github.com/crn4/writ/agent/tunnel"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/dns"
	"github.com/crn4/writ/draft"
	"github.com/crn4/writ/filter"
	"github.com/crn4/writ/follow"
	"github.com/crn4/writ/gate"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/probe"
	"github.com/crn4/writ/relay"
	"github.com/crn4/writ/roster"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/state"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun"
)

const callTimeout = 10 * time.Second

var (
	ErrGenesis  = chain.ErrGenesis
	ErrForeign  = errors.New("agent: not an operation this node signs")
	ErrEnrolled = errors.New("agent: this node key is already in the state")

	errDNSSocket = errors.New("agent: the parent's DNS descriptors are not a UDP socket and a TCP listener")
)

type Agent struct {
	cfg     config.Config
	keys    *keys.Keys
	chainID []byte
	l       *ledger.Ledger
	chain   *chain.Chain
	http    *http.Client
	tun     *tunnel.Tunnel
	d       *daemon.Daemon[nodeplan.Plan]
	ctl     *control.Server
	src     *nodeplan.Ledger
	book    reach.Book
	ends    []tunnel.Endpoint
	reach   *reach.Worker
	port    uint16
	bind    *reflex.Bind
	reflect atomic.Pointer[[]netip.AddrPort]
	relays  atomic.Pointer[[]netip.AddrPort]
	moved   chan struct{}
	sym     atomic.Bool
	held    reflexHold
	relayed atomic.Int32
	plane
	bound   boundState
	gw      *gateway
	choice  *routes.Watch
	chosen  atomic.Pointer[[]control.Route]
	members *members.Registry
	mstats  []tunnel.Stat
	peers   *peerWatch
	gate    *gate.Gate
	network string
	view    atomic.Pointer[peerview.View]
}

type Parent interface {
	Address(netip.Addr) error
	DNS() ([]*os.File, error)
	Resolver() (bool, error)
}

func Genesis(path string) (*genesis.Genesis, error) { return chain.Genesis(path) }

func (a *Agent) RoutesChanged(epoch byte) {
	a.choice.Wake(epoch)
	a.d.Wake()
}

type addressed struct {
	nodeplan.Installer
	assign  func(netip.Addr) error
	listen  func()
	names   func(*dns.Table)
	forward func(*dnsd.Upstream)
	routes  func([]op.Prefix)
	view    func(c *dataplane.Config, names *dns.Table, protocol uint64)
	chosen  func(p *dataplane.Config, c []dataplane.Choice, s []dataplane.ChoiceState)
	refused func()
	peers   *peerWatch
	v6, v4  bool
}

func (t *addressed) Apply(v nodeplan.Plan) (int, error) {
	c := v.Config
	fresh := false
	if t.assign != nil && !t.v6 {
		if err := t.assign(netip.AddrFrom16(c.IPv6)); err != nil {
			return 0, err
		}
		t.v6, fresh = true, true
	}
	if t.assign != nil && c.HasIPv4 && !t.v4 {
		if err := t.assign(netip.AddrFrom4(c.IPv4)); err != nil {
			return 0, err
		}
		t.v4, fresh = true, true
	}
	if fresh && t.listen != nil {
		t.listen()
	}
	if t.routes != nil {
		t.routes(v.Routes)
	}
	if t.chosen != nil {
		t.chosen(v.Config, v.Choice, v.Chosen)
	}
	n, err := nodeplan.Install{Installer: t.Installer}.Apply(v)
	if err == nil && t.refused != nil {
		t.refused()
	}
	if err == nil && t.names != nil {
		t.names(v.Names)
	}
	if err == nil && t.peers != nil {
		t.peers.see(c.Peers)
	}
	if err == nil && t.view != nil {
		t.view(c, v.Names, v.Protocol)
	}
	return n, err
}

func (t *addressed) Stale() {
	if t.peers != nil {
		t.peers.forget()
	}
	if t.names != nil {
		t.names(nil)
	}
	if t.forward != nil {
		t.forward(nil)
	}
	t.Installer.Stale()
}

func Open(ctx context.Context, cfg config.Config, k *keys.Keys, td tun.Device, bind conn.Bind, log *slog.Logger, parent Parent, waiting func(on bool, err error)) (*Agent, error) {
	return open(ctx, cfg, k, td, bind, log, parent, waiting, nil)
}

func open(ctx context.Context, cfg config.Config, k *keys.Keys, td tun.Device, bind conn.Bind, log *slog.Logger, parent Parent, waiting func(on bool, err error), wall func() time.Time) (*Agent, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	cp := chain.Params{Genesis: cfg.Genesis, Dir: cfg.Dir, Anchors: cfg.Anchors, RelayPort: cfg.Endpoints.RelayPort, Light: cfg.Light, Freshness: cfg.Freshness, Waiting: waiting, Wall: wall}
	rb, rebinding := bind.(rebinder)
	var dialer *bound.Dialer
	if rebinding {
		dialer = bound.NewDialer(rb.Interfaces())
		cp.Dial = dialer.DialContext
	}
	ch, err := chain.Open(ctx, cp, log)
	if err != nil {
		return nil, err
	}
	g, l := ch.Genesis, ch.Ledger
	a := &Agent{cfg: cfg, keys: k, chainID: ch.ChainID, l: l, chain: ch, http: ch.HTTP, plane: plane{log: log, parent: parent}, gate: ch.Gate, moved: make(chan struct{}, 1),
		network: string(g.Params.NetworkName.Bytes())}
	if rebinding {
		a.bound.b, a.bound.idle = rb, dialer.Reset
		a.bound.hostAddresses()
		a.bound.tun, _ = td.Name()
		if pb, ok := parent.(interface {
			Bound(on bool, epoch byte) error
		}); ok {
			a.bound.report = pb.Bound
		}
	}
	flt, err := newFilter(&cfg.Filter)
	if err != nil {
		return nil, err
	}
	tc := tunnel.Config{PrivateKey: k.WireGuard, ListenPort: cfg.Tunnel.ListenPort, Keepalive: uint16(time.Duration(cfg.Tunnel.Keepalive) / time.Second), Retry: time.Duration(cfg.Tunnel.Retry)}
	a.bind = reflex.NewBind(bind, reflex.PacketSize(cfg.Tunnel.MTU))
	a.bind.SetPongRate(cfg.Endpoints.PongRate)
	if a.tun, err = tunnel.New(td, a.bind, tc, flt, &a.book, tunnel.ErrorLogger()); err != nil {
		return nil, err
	}
	a.choice = routes.NewWatch(cfg.Routes.File, 0, g.Params.NetworkPrefix, cfg.Routes.Max, (runtime.GOOS == "linux" || runtime.GOOS == "darwin") && !cfg.Gateway.Enabled, func(err error) { log.Warn("routes", "err", err) })
	a.choice.NoExit = runtime.GOOS == "darwin"
	a.choice.OnRead = func(epoch byte, changed bool) {
		if err := a.bound.read(epoch, changed); err != nil {
			a.log.Warn("sockets outside the tunnel", "err", err)
		}
	}
	src, err := nodeplan.NewLedger(l, k.NodePublic().ID(), uint32(time.Duration(cfg.DNS.TTL)/time.Second), a.choice)
	if err != nil {
		a.close()
		return nil, err
	}
	a.src = src
	if a.reach, err = a.newReach(g, td); err != nil {
		a.close()
		return nil, err
	}
	a.peers = newPeerWatch()
	inst := &addressed{Installer: a.tun, chosen: a.setChosen, peers: a.peers, view: a.setView}
	if parent != nil {
		inst.assign = parent.Address
	}
	if err := a.openNames(&cfg, g, inst); err != nil {
		a.close()
		return nil, err
	}
	if cfg.Gateway.Enabled {
		own, err := td.Name()
		if err != nil {
			a.close()
			return nil, err
		}
		a.gw = &gateway{network: g.Params.NetworkPrefix, skip: own, tun: a.tun, log: log, host: hostNets, v4only: runtime.GOOS == "darwin"}
		inst.routes = a.gw.setRoutes
	}
	lp := cfg.Loop
	if a.d, err = daemon.New(daemon.Config{Tick: time.Duration(lp.Tick), Sweep: time.Duration(lp.Sweep), Step: time.Duration(lp.Step)},
		src, ch, inst, flt, log); err != nil {
		a.close()
		return nil, err
	}
	if err := a.admitMembers(ch.Gate.Now, inst); err != nil {
		a.close()
		return nil, err
	}
	if a.ctl, err = control.Listen(cfg.Control.Socket, a, a.allowed, callTimeout, cfg.Control.MaxClients, log); err != nil {
		a.close()
		return nil, err
	}
	return a, nil
}

func (a *Agent) admitMembers(now func() time.Time, inst *addressed) error {
	reg, adm, err := newMembers(&a.cfg.Pool, members.Deps{Now: now, Wall: time.Now, Node: &a.keys.Node, Send: a.sendTo, Activity: a.memberActivity,
		Log: a.log}, a.bind.Receiving)
	if err != nil {
		return err
	}
	if err := a.bind.Admit(adm); err != nil || reg == nil {
		return err
	}
	a.members = reg
	a.src.SetMembers(reg)
	a.d.SetAdmitter(reg)
	inst.refused = func() { reg.Drop(a.tun.Refused()) }
	return nil
}

func newMembers(pc *config.Pool, deps members.Deps, receive func(bool)) (*members.Registry, *reflex.Admission, error) {
	if !pc.Receiver {
		return nil, nil, nil
	}
	deps.Receive = receive
	reg, err := members.New(members.Config{MaxMembers: pc.MaxMembers, Deny: pc.Deny, Queue: pc.Queue, Idle: time.Duration(pc.Idle)}, deps)
	if err != nil {
		return nil, nil, err
	}
	return reg, &reflex.Admission{Queue: reg.Queue(), Notify: reg.Notify, Rotate: time.Duration(pc.CookieRotate), CookieRate: pc.CookieRate,
		IntroduceRate: pc.IntroduceRate, Buckets: pc.Buckets, SourceFloor: pc.SourceFloor, QueueShare: pc.QueueShare}, nil
}

func (a *Agent) sendTo(to netip.AddrPort, b []byte) {
	if ep, err := a.bind.ParseEndpoint(to.String()); err == nil {
		a.bind.Send([][]byte{b}, ep)
	}
}

func (a *Agent) memberActivity(dst []members.Activity) []members.Activity {
	var err error
	if a.mstats, err = a.tun.MemberStats(a.mstats[:0]); err != nil {
		a.log.Warn("member statistics", "err", err)
	}
	for i := range a.mstats {
		dst = append(dst, members.Activity{WireGuard: a.mstats[i].WireGuard, Last: a.mstats[i].Last})
	}
	return dst
}

func (a *Agent) newReach(g *genesis.Genesis, td tun.Device) (*reach.Worker, error) {
	ec := a.cfg.Endpoints
	adv, err := a.cfg.Advertised()
	if err != nil {
		return nil, err
	}
	own, err := td.Name()
	if err != nil {
		return nil, err
	}
	seq, err := reach.OpenSeq(a.cfg.Seq())
	if err != nil {
		return nil, err
	}
	policy := reach.Policy{Discover: ec.Discover, Skip: ec.Skip, Own: own, Advertise: adv, Loopback: ec.Loopback, Network: g.Params.NetworkPrefix}
	for _, ad := range adv {
		if !policy.Usable(ad) {
			a.log.Warn("an advertised address is never published", "address", ad.String())
		}
	}
	w := reach.New(reach.Config{ChainID: a.chainID, Key: &a.keys.Node, Timeout: time.Duration(ec.Timeout), MaxTargets: ec.MaxTargets, Switch: time.Duration(ec.Switch), Session: time.Duration(ec.Session), PublishGap: time.Duration(ec.PublishGap), Seq: seq,
		Book: &a.book, Set: a.setEndpoints, Routable: a.routable, Log: a.log, Policy: policy})
	a.reach = w
	a.watchRoster(a.chain)
	return w, nil
}

type rosterSource interface {
	Roster() *roster.Roster
	SetOnRoster(func(*roster.Roster))
}

func (a *Agent) watchRoster(src rosterSource) {
	a.useRoster(src.Roster())
	src.SetOnRoster(a.useRoster)
}

func (a *Agent) useRoster(r *roster.Roster) {
	anchors := make([]reach.Anchor, len(r.Entries))
	for i := range r.Entries {
		anchors[i] = reach.NewHTTP(r.Entries[i].URL, a.http, a.cfg.Endpoints.MaxAnswer)
	}
	reflect, relays := r.Reflectors(), r.Relays()
	a.reflect.Store(&reflect)
	a.relays.Store(&relays)
	a.reach.SetAnchors(anchors)
	a.reach.SetRelays(relays)
	select {
	case a.moved <- struct{}{}:
	default:
	}
}

func (a *Agent) relayList() []netip.AddrPort {
	if p := a.relays.Load(); p != nil {
		return *p
	}
	return nil
}

func (a *Agent) reflectors() []netip.AddrPort {
	if p := a.reflect.Load(); p != nil {
		return *p
	}
	return nil
}

func (a *Agent) setEndpoints(ts []reach.Target, live []time.Time) error {
	a.ends = a.ends[:0]
	for i := range ts {
		a.ends = append(a.ends, tunnel.Endpoint{WireGuard: ts[i].WireGuard, Addr: ts[i].Addr})
	}
	return a.tun.SetEndpoints(a.ends, live)
}

func (a *Agent) routable(to netip.AddrPort) bool {
	var d net.Dialer
	if a.bound.b != nil {
		d.Control = a.bound.b.Interfaces().Control
	}
	return reach.Routable(&d, to)
}

func (a *Agent) snapshot() (reach.Snapshot, bool, error) {
	if !a.d.Status().Fresh {
		return reach.Snapshot{}, false, nil
	}
	v, err := a.src.Plan()
	c := v.Config
	if errors.Is(err, daemon.ErrNotEnrolled) || errors.Is(err, dataplane.ErrNotInForce) {
		return reach.Snapshot{}, false, nil
	}
	if err != nil {
		return reach.Snapshot{}, false, err
	}
	height, hash, err := a.chain.Trusted()
	if err != nil {
		return reach.Snapshot{}, false, err
	}
	if a.port == 0 {
		if a.port, err = a.tun.Port(); err != nil {
			return reach.Snapshot{}, false, err
		}
	}
	s := a.l.State()
	snap := reach.Snapshot{Self: a.keys.NodePublic(), Height: height, Hash: hash, Port: a.port, Peers: make([]reach.Peer, 0, len(c.Peers))}
	for i := range c.Peers {
		k := s.Key(s.Node(c.Peers[i].Node).Key)
		pk, err := sig.ParsePublicKey(k.Alg, k.Raw())
		if err != nil {
			continue
		}
		snap.Peers = append(snap.Peers, reach.Peer{ID: k.ID, Key: pk, WireGuard: c.Peers[i].WireGuard})
	}
	return snap, true, nil
}

func (a *Agent) endpoints(ctx context.Context) {
	round := time.NewTicker(time.Duration(a.cfg.Endpoints.Interval))
	defer round.Stop()
	check := time.NewTicker(time.Duration(a.cfg.Endpoints.Switch))
	defer check.Stop()
	direct := time.NewTicker(time.Duration(a.cfg.Endpoints.Direct))
	defer direct.Stop()
	hello := time.NewTicker(time.Duration(a.cfg.Endpoints.Keepalive))
	defer hello.Stop()
	changes, err := netwatch.Watch(ctx)
	if err != nil {
		a.log.Warn("network changes", "err", err)
	}
	settle := time.NewTimer(time.Hour)
	settle.Stop()
	defer settle.Stop()
	soon := time.NewTimer(time.Hour)
	soon.Stop()
	defer soon.Stop()
	gap := time.Duration(a.cfg.Endpoints.Gap)
	retry := backoff{base: gap, max: time.Duration(a.cfg.Endpoints.Interval)}
	rctx, stop := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer wg.Wait()
	defer stop()
	rounds := make(chan []netip.AddrPort, 1)
	reg := a.registering()
	wg.Go(func() { reg.run(rctx, rounds, &wg) })
	var last time.Time
	settling, tick := false, false
	var snap reach.Snapshot
	var have bool
	ifcs := a.interfaces()
	select {
	case <-a.moved:
	default:
	}
	var raw []tunnel.Stat
	var stats []reach.Stat
	for {
		if e := a.d.Do(ctx, func() {
			var err error
			if snap, have, err = a.snapshot(); err != nil {
				a.log.Warn("endpoints", "err", err)
			}
		}); e != nil {
			return
		}
		if have {
			soon.Stop()
			peers := a.pingPeers(&snap)
			a.bind.SetPeers(peers)
			a.bind.KeepRelays(peers.Keys)
			offer(rounds, a.relayList())
			local := reach.Local{Interfaces: ifcs, Reflexive: a.reflexive(ctx, ifcs)}
			err := a.reach.Round(ctx, &snap, &local)
			if err != nil {
				a.log.Warn("endpoints", "err", err)
			}
			if learned := a.reach.Learned(&snap); len(learned) > 0 {
				a.retryDirect(ctx, &snap, learned)
			}
			var wait time.Duration
			if errors.Is(err, reach.ErrNoAnswer) {
				wait = retry.next()
			} else {
				retry.reset()
			}
			wait = nextRound(wait, a.reach.Republish(), gap)
			if wait > 0 {
				soon.Reset(wait)
			}
			last = time.Now()
		} else {
			offer(rounds, nil)
		}
		for next := false; !next; {
			select {
			case <-ctx.Done():
				return
			case <-round.C:
				tick, next = true, true
			case <-a.moved:
				soon.Reset(max(time.Until(last.Add(gap)), 0))
			case <-a.peers.wake:
				if wait := time.Until(last.Add(gap)); wait > 0 {
					soon.Reset(wait)
				} else {
					next = true
				}
			case <-soon.C:
				next = true
			case <-hello.C:
				if have {
					a.bind.Hello(a.relayList())
				}
			case <-direct.C:
				if have {
					retries := a.reach.Relayed(&snap)
					a.relayed.Store(int32(len(retries)))
					a.retryDirect(ctx, &snap, retries)
				}
			case <-changes:
				if !settling {
					settle.Reset(time.Duration(a.cfg.Endpoints.Settle))
					settling = true
				}
			case <-settle.C:
				settling = false
				if err := a.bound.refresh(); err != nil {
					a.log.Warn("sockets outside the tunnel", "err", err)
				}
				next = a.changed(&ifcs)
			case <-check.C:
				if a.changed(&ifcs) || !have {
					next = true
					if err := a.bound.refresh(); err != nil {
						a.log.Warn("sockets outside the tunnel", "err", err)
					}
				} else {
					var err error
					if raw, err = a.tun.Stats(raw[:0]); err != nil {
						a.log.Warn("peer statistics", "err", err)
					}
					stats = convert(stats[:0], raw)
					a.reach.Rotate(&snap, stats)
					a.relayed.Store(int32(len(a.reach.Relayed(&snap))))
				}
			}
			var wait time.Duration
			if next, wait = paced(next, last, gap, time.Now()); wait > 0 {
				soon.Reset(wait)
			}
		}
		if tick {
			ifcs, tick = a.interfaces(), false
		}
	}
}

func nextRound(backoff, again, gap time.Duration) time.Duration {
	if again > 0 && (backoff == 0 || max(again, gap) < backoff) {
		return max(again, gap)
	}
	return backoff
}

func paced(next bool, last time.Time, gap time.Duration, now time.Time) (bool, time.Duration) {
	if wait := last.Add(gap).Sub(now); next && !last.IsZero() && wait > 0 {
		return false, wait
	}
	return next, 0
}

type backoff struct {
	base, max, cur time.Duration
}

func (b *backoff) next() time.Duration {
	b.cur = min(max(2*b.cur, b.base), b.max)
	return b.cur
}

func (b *backoff) reset() { b.cur = 0 }

func sameInterface(a, b reach.Interface) bool {
	return a.Name == b.Name && a.Up == b.Up && slices.Equal(a.Addrs, b.Addrs)
}

func convert(dst []reach.Stat, raw []tunnel.Stat) []reach.Stat {
	for i := range raw {
		dst = append(dst, reach.Stat{WireGuard: raw[i].WireGuard, Last: raw[i].Last, Tx: raw[i].Tx, Relayed: strings.HasPrefix(raw[i].Endpoint, relay.TargetPrefix)})
	}
	return dst
}

func (a *Agent) changed(ifcs *[]reach.Interface) bool {
	now, ok := a.interfacesNow()
	if !ok || slices.EqualFunc(now, *ifcs, sameInterface) {
		return false
	}
	*ifcs = now
	return true
}

func (a *Agent) interfaces() []reach.Interface {
	ifcs, _ := a.interfacesNow()
	return ifcs
}

func (a *Agent) interfacesNow() ([]reach.Interface, bool) {
	if !a.cfg.Endpoints.Discover {
		return nil, true
	}
	ifcs, err := listInterfaces()
	if err != nil {
		a.log.Warn("interfaces", "err", err)
		return nil, false
	}
	return a.reach.Relevant(ifcs), true
}

func (a *Agent) pingPeers(snap *reach.Snapshot) *reflex.Peers {
	p := &reflex.Peers{Self: snap.Self.ID(), ChainID: a.chainID, Keys: make(map[op.KeyID]sig.PublicKey, len(snap.Peers)),
		Window: time.Duration(a.cfg.Endpoints.PingWindow), Now: time.Now}
	for i := range snap.Peers {
		p.Keys[snap.Peers[i].ID] = snap.Peers[i].Key
	}
	return p
}

func (a *Agent) retryDirect(ctx context.Context, snap *reach.Snapshot, retries []reach.Retry) {
	if len(retries) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(a.cfg.Endpoints.Probe))
	defer cancel()
	self := snap.Self.ID()
	found := make([]netip.AddrPort, len(retries))
	var wg sync.WaitGroup
	for i := range retries {
		r := &retries[i]
		wg.Go(func() {
			found[i], _ = a.bind.Ping(ctx, r.Addrs, func(n probe.Nonce) ([]byte, error) {
				p := probe.Ping{From: self, To: r.ID, Time: uint64(time.Now().Unix()), Nonce: n}
				if err := p.Sign(&a.keys.Node, a.chainID, rand.Reader); err != nil {
					return nil, err
				}
				return p.Append(nil), nil
			})
		})
	}
	wg.Wait()
	for i := range retries {
		if found[i].IsValid() {
			a.reach.Direct(snap, retries[i].ID, found[i])
		}
	}
}

func (a *Agent) reflexive(ctx context.Context, ifcs []reach.Interface) netip.AddrPort {
	reflect := a.reflectors()
	ctx, cancel := context.WithTimeout(ctx, time.Duration(a.cfg.Endpoints.Probe))
	defer cancel()
	got, err := a.bind.Probe(ctx, reflect)
	if err != nil {
		a.log.Debug("reflexive address", "err", err)
	}
	refl, sym := a.held.next(len(reflect), got, ifcs, a.cfg.Endpoints.ReflexHold)
	if a.sym.Swap(sym) != sym {
		a.log.Info("address mapping", "symmetric", sym)
	}
	return refl
}

func (a *Agent) allowed(uid uint32) bool {
	return uid == 0 || uid == uint32(os.Getuid()) || slices.Contains(a.cfg.Control.Allow, uid)
}

type plane struct {
	log    *slog.Logger
	parent Parent
	names  *dnsd.Server
	served atomic.Int32
	dns    atomic.Int32
}

const (
	dnsUnknown int32 = iota
	dnsIntegrated
	dnsNotIntegrated
)

var listInterfaces = reach.Interfaces

var dnsStates = [...]string{dnsUnknown: "served, integration unknown", dnsIntegrated: "integrated", dnsNotIntegrated: "not integrated"}

func memberBind(b conn.Bind, mtu int) *reflex.Bind {
	return reflex.NewBind(b, reflex.PacketSize(mtu))
}

func newFilter(fc *config.Filter) (*filter.Filter, error) {
	start := time.Now()
	return filter.New(nodeplan.FilterConfig(fc), func() int64 { return int64(time.Since(start)) })
}

func (p *plane) openNames(cfg *config.Config, g *genesis.Genesis, inst *addressed) error {
	if !cfg.DNS.Enabled {
		return nil
	}
	var err error
	if p.names, err = dnsd.New(dnsd.Config{Zone: dns.Zone(g.Params.NetworkName.Bytes()), Clients: cfg.DNS.TCPClients, Idle: time.Duration(cfg.DNS.TCPIdle),
		Pause: time.Duration(cfg.DNS.Pause), Inflight: cfg.Exit.Inflight}); err != nil {
		return err
	}
	inst.names, inst.forward = p.names.Set, p.names.SetUpstream
	if p.parent != nil {
		inst.listen = p.listenAndCheck
	}
	return nil
}

func (p *plane) dnsState() string {
	switch {
	case p.names == nil:
		return "disabled"
	case p.served.Load() == 0:
		return "not served"
	}
	return dnsStates[p.dns.Load()]
}

func (p *plane) checkDNS() {
	if p.names == nil || p.parent == nil || p.served.Load() == 0 {
		return
	}
	integrated, err := p.parent.Resolver()
	switch {
	case err != nil:
		p.dns.Store(dnsUnknown)
	case integrated:
		p.dns.Store(dnsIntegrated)
	default:
		p.dns.Store(dnsNotIntegrated)
	}
}

func (p *plane) watchDNS(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			p.checkDNS()
		}
	}
}

func (p *plane) listenAndCheck() {
	p.listenDNS()
	p.checkDNS()
}

func (p *plane) listenDNS() {
	files, err := p.parent.DNS()
	if err != nil {
		p.log.Warn("DNS not served", "err", err)
		return
	}
	for i := 0; i+1 < len(files); i += 2 {
		if err := p.serveDNS(files[i], files[i+1]); err != nil {
			p.log.Warn("DNS not served", "err", err)
			continue
		}
		p.served.Add(1)
	}
}

func (p *plane) serveDNS(uf, tf *os.File) error {
	defer uf.Close()
	defer tf.Close()
	pc, err := net.FilePacketConn(uf)
	if err != nil {
		return err
	}
	l, err := net.FileListener(tf)
	if err != nil {
		pc.Close()
		return err
	}
	u, ok1 := pc.(*net.UDPConn)
	t, ok2 := l.(*net.TCPListener)
	if !ok1 || !ok2 {
		pc.Close()
		l.Close()
		return errDNSSocket
	}
	return p.names.Serve(u, t)
}

func (a *Agent) close() {
	if a.names != nil {
		a.names.Close()
	}
	if a.ctl != nil {
		a.ctl.Close()
	}
	a.tun.Close()
}

func (a *Agent) Run(ctx context.Context) error {
	go func() {
		if err := a.ctl.Serve(); !errors.Is(err, net.ErrClosed) {
			a.log.Error("control socket stopped", "err", err)
		}
	}()
	defer a.close()
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.endpoints(ctx)
	}()
	if a.names != nil && a.parent != nil {
		checked := make(chan struct{})
		go func() {
			defer close(checked)
			a.watchDNS(ctx, time.Duration(a.cfg.DNS.Refresh))
		}()
		defer func() {
			cancel()
			<-checked
		}()
	}
	if a.gw != nil {
		watched := make(chan struct{})
		go func() {
			defer close(watched)
			a.gw.watch(ctx)
		}()
		defer func() {
			cancel()
			<-watched
		}()
	}
	defer func() {
		cancel()
		<-done
	}()
	err := a.d.Run(ctx)
	if follow.Holds(err) {
		a.log.Error("the network runs rules this release does not implement; install a newer writ-agent", "err", err)
		<-ctx.Done()
		return ctx.Err()
	}
	return err
}

func (a *Agent) Status() control.Status {
	st := a.d.Status()
	id, wg := a.keys.NodePublic().ID(), a.keys.WireGuardPublic()
	return control.Status{Node: hex.EncodeToString(id[:]), WireGuard: hex.EncodeToString(wg[:]), Height: st.Height, Fresh: st.Fresh,
		Up: st.Up, Peers: st.Peers, Symmetric: a.sym.Load(), Relayed: int(a.relayed.Load()), DNS: a.dnsState(), Routes: a.routeStatus()}
}

func exitUpstream(cfg *config.Config, p *dataplane.Config, c []dataplane.Choice, s []dataplane.ChoiceState) *dnsd.Upstream {
	if !dataplane.IsExit(c) || slices.ContainsFunc(s, func(x dataplane.ChoiceState) bool { return x != dataplane.ChoiceInForce }) {
		return nil
	}
	rs, err := cfg.ExitResolvers()
	if err != nil || len(rs) == 0 {
		return nil
	}
	var own [16]byte
	copy(own[:], p.Network[:])
	up := &dnsd.Upstream{Resolvers: rs, V6: netip.AddrFrom16(p.IPv6), Port: cfg.Exit.Port, Timeout: time.Duration(cfg.Exit.Timeout),
		Network: []netip.Prefix{params.CarrierGrade, netip.PrefixFrom(netip.AddrFrom16(own), 48)}}
	if p.HasIPv4 {
		up.V4 = netip.AddrFrom4(p.IPv4)
	}
	return up
}

func (a *Agent) setChosen(p *dataplane.Config, c []dataplane.Choice, s []dataplane.ChoiceState) {
	if err := a.bound.set(len(c) > 0); err != nil {
		a.log.Warn("sockets outside the tunnel", "err", err)
	}
	if a.names != nil {
		up := exitUpstream(&a.cfg, p, c, s)
		if up != nil && a.bound.b != nil {
			if up.Control, up.Local = a.bound.tunnel(), a.bound.local; up.Control == nil {
				up = nil
			}
		}
		a.names.SetUpstream(up)
	}
	out := make([]control.Route, len(c))
	for i := range c {
		out[i] = control.Route{Gateway: hex.EncodeToString(c[i].Gateway[:]), Prefix: dataplane.NetPrefix(c[i].Prefix).String(), State: s[i].String()}
	}
	a.chosen.Store(&out)
}

func (a *Agent) routeStatus() []control.Route {
	p := a.chosen.Load()
	if p == nil {
		return nil
	}
	out := slices.Clone(*p)
	var ends []netip.Addr
	if stats, err := a.tun.Stats(nil); err == nil {
		for _, s := range stats {
			if e, err := netip.ParseAddrPort(s.Endpoint); err == nil {
				ends = append(ends, e.Addr().Unmap())
			}
		}
	}
	for _, e := range slices.Concat(a.reflectors(), a.relayList()) {
		ends = append(ends, e.Addr().Unmap())
	}
	for i := range out {
		pfx, err := netip.ParsePrefix(out[i].Prefix)
		if err == nil && slices.ContainsFunc(ends, pfx.Contains) {
			out[i].State += ", an endpoint inside"
		}
	}
	return out
}

func (a *Agent) Sign(b []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout-time.Second)
	defer cancel()
	var out []byte
	var err error
	if e := a.d.Do(ctx, func() { out, err = a.sign(b) }); e != nil {
		return nil, e
	}
	return out, err
}

func (a *Agent) sign(b []byte) ([]byte, error) {
	s := a.l.State()
	lim := s.Params().Limits
	d, err := draft.Decode(b, &lim)
	if err != nil {
		return nil, err
	}
	o := &d.Op
	own := a.keys.NodePublic().ID()
	if !bytes.Equal(o.ChainID, a.chainID) {
		return nil, ErrForeign
	}
	switch o.Kind {
	case op.KindEnroll:
		if o.Body.Enroll.Node.ID() != own || o.Body.Enroll.WireGuard != a.keys.WireGuardPublic() {
			return nil, ErrForeign
		}
		if _, known := s.KeyByID(own); known {
			return nil, ErrEnrolled
		}
	case op.KindRetire:
		fid, ok := s.FactByRef(o.Body.Retire.Node)
		kid, known := s.KeyByID(own)
		if o.Author != own || !ok || !known || s.Fact(fid).Kind != state.FactNode || s.Node(fid).Key != kid {
			return nil, ErrForeign
		}
	default:
		return nil, ErrForeign
	}
	if _, err := d.Sign(&a.keys.Node, rand.Reader); err != nil {
		return nil, err
	}
	a.log.Info("signed", "kind", fmt.Sprint(o.Kind), "counter", o.Counter)
	return d.Append(nil), nil
}

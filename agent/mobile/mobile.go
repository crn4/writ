package mobile

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/crn4/writ/agent/buildinfo"
	"github.com/crn4/writ/agent/clock"
	"github.com/crn4/writ/agent/daemon"
	"github.com/crn4/writ/agent/keys"
	"github.com/crn4/writ/agent/peerview"
	"github.com/crn4/writ/agent/reach"
	"github.com/crn4/writ/agent/reflex"
	"github.com/crn4/writ/agent/statusd"
	"github.com/crn4/writ/agent/tunnel"
	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/bundle"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/dns"
	"github.com/crn4/writ/filter"
	"github.com/crn4/writ/follow"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/gate"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/relay"
	"github.com/crn4/writ/roster"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/state"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun"
)

var (
	ErrStopped = errors.New("mobile: the core is stopped")
	errGenesis = errors.New("mobile: the ledger was made from another genesis")
)

type Clock interface {
	Seconds() (uint64, error)
	Boot() (fresh.BootID, error)
}

type OpenTUN func(mtu int) (tun.Device, error)

const tapFrames = 32

type Core struct {
	net        *bundle.Network
	node       op.PubKey
	signer     *sig.PrivateKey
	applied    *sync.Mutex
	wg         [32]byte
	ctx        context.Context
	dir        string
	set        Settings
	log        *slog.Logger
	logs       *ring
	l          *ledger.Ledger
	pinned     *follow.Pinned
	gate       *gate.Gate
	tun        *tunnel.Tunnel
	bind       *reflex.Bind
	d          *daemon.Daemon[daemon.Plan]
	ends       *endpoints
	choice     *choices
	res        *resolver
	tap        *tap
	view       atomic.Pointer[view]
	devices    atomic.Pointer[peerview.View]
	ipv4       atomic.Pointer[netip.Addr]
	kick       chan struct{}
	registered atomic.Bool
	installed  atomic.Bool
	changed    *change
	looped     chan struct{}
	served     chan struct{}
	reround    atomic.Bool
	looked     atomic.Pointer[lookedAt]
	pins       []fresh.Anchor
	anchors    atomic.Pointer[[]fresh.Anchor]
	root       root
	trust      follow.Trust
	head       atomic.Pointer[follow.Trust]
	force      atomic.Bool
	stopped    atomic.Bool
	life       sync.RWMutex
	failure    atomic.Pointer[failed]
	relayList  atomic.Pointer[[]netip.AddrPort]
	relayAt    atomic.Int32
	entry      []roster.Boot
	relayPort  uint16
	roster     atomic.Pointer[roster.Roster]
	rostered   uint64
	unpinned   bool
	timed      bool
	server     *reach.Worker
	inst       *installer
	client     *http.Client
	fc         *http.Client
	cancel     context.CancelFunc
	done       chan struct{}
	stop       sync.Once
}

func Start(dir string, rawBundle, rawKeys []byte, open OpenTUN) (*Core, error) {
	return start(dir, rawBundle, rawKeys, open, conn.NewStdNetBind(), clock.System{})
}

func start(dir string, rawBundle, rawKeys []byte, open OpenTUN, bind conn.Bind, clk Clock) (*Core, error) {
	n, err := bundle.Parse(rawBundle)
	if err != nil {
		return nil, err
	}
	k, err := keys.Parse(rawKeys)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	set, err := loadSettings(filepath.Join(dir, SettingsFile))
	if err != nil {
		return nil, err
	}
	if set.MemoryLimit > 0 {
		debug.SetMemoryLimit(set.MemoryLimit)
	}
	if set.Procs > 0 {
		runtime.GOMAXPROCS(set.Procs)
	}
	c := &Core{net: n, node: k.NodePublic(), wg: k.WireGuardPublic(), dir: dir, set: set, logs: openRing(set.LogLines, filepath.Join(dir, LogFile)), done: make(chan struct{}),
		kick: make(chan struct{}, 1), looped: make(chan struct{}), served: make(chan struct{}), applied: &sync.Mutex{}, changed: newChange()}
	node := k.Node
	c.signer = &node
	c.entry, c.relayPort = bootOf(n), relayPortOf(n, set.RelayPort)
	c.ctx, c.cancel = context.WithCancel(context.Background())
	defer func() {
		if err != nil {
			if c.log != nil {
				c.log.Error("the core did not start", "err", err)
			}
			c.cancel()
			c.logs.close()
		}
	}()
	c.log = slog.New(slog.NewTextHandler(c.logs, nil))
	if c.pins, err = anchortls.Pinned(n.Keys); err != nil {
		return nil, err
	}
	r, fresh, err := prepare(dir, n, k)
	if err != nil {
		return nil, err
	}
	if fresh {
		c.log.Info("a new ledger for this network package and these keys", "trusted", n.TrustHeight)
	}
	cleared, err := follow.ClearPartial(filepath.Join(dir, ledgerDir))
	if err != nil {
		return nil, err
	}
	if cleared {
		c.log.Warn("the ledger directory has no genesis; it is removed and built again")
	}
	booted := false
	if set.Snapshot {
		booted = c.boot(&r)
	}
	c.root = r
	if c.l, err = openLedger(filepath.Join(dir, ledgerDir), &n.Genesis); err != nil {
		return nil, err
	}
	want, marker := follow.Trust{Height: int64(n.TrustHeight), Hash: n.TrustHash}, filepath.Join(dir, strandedFile)
	if !booted && set.Snapshot && n.TrustHeight >= 2 && n.TrustHeight > c.l.Height() && !follow.StrandTried(marker, want) && c.stranded(c.l.Height()) {
		c.log.Warn("the anchors no longer hold the blocks above the ledger; it starts again from a snapshot below the trusted block", "ledger", c.l.Height(), "trusted", n.TrustHeight)
		if err = follow.Strand(marker, want, filepath.Join(dir, ledgerDir)); err != nil {
			return nil, errors.Join(err, follow.Unstrand(marker))
		}
		c.boot(&r)
		if err := follow.Unstrand(marker); err != nil {
			c.log.Warn("removing the record of a snapshot attempt", "err", err)
		}
		c.root = r
		if c.l, err = openLedger(filepath.Join(dir, ledgerDir), &n.Genesis); err != nil {
			return nil, err
		}
	}
	if unverified(&r, c.l.Height()) {
		c.log.Info("the ledger has no verified head yet; replaying it", "height", c.l.Height())
		if err = os.RemoveAll(filepath.Join(dir, ledgerDir)); err != nil {
			return nil, err
		}
		if c.l, err = openLedger(filepath.Join(dir, ledgerDir), &n.Genesis); err != nil {
			return nil, err
		}
	}
	if cut := c.l.Cut(); cut > 0 {
		c.log.Warn("the ledger's last record was torn and is cut", "bytes", cut, "height", c.l.Height())
	}
	c.trust = trustFor(n, r.trust, c.l.Height())
	if int64(c.l.Height()) == c.trust.Height {
		c.head.Store(&c.trust)
	}
	if err = c.publish(false); err != nil {
		return nil, err
	}
	c.ipv4.Store(ownIPv4(c.l.State(), c.node.ID()))
	c.choice = newChoices(filepath.Join(dir, GatewaysFile), n.Genesis.Params.NetworkPrefix, set.RoutesMax, c.l, c.node.ID())
	if err := c.choice.load(); err != nil {
		c.log.Warn("the chosen gateways are not used", "err", err)
	}
	c.choice.Choice()
	if err = c.assemble(open, bind, clk, k); err != nil {
		return nil, err
	}
	c.log.Info("the core started", "version", buildinfo.Revision(), "height", c.l.Height(), "trusted", c.trust.Height)
	go c.run(c.ctx)
	go c.servers(c.ctx, c.server)
	go c.relays(c.ctx)
	return c, nil
}

func (c *Core) check(height uint64, hash [32]byte) (fresh.Head, error) {
	ctx, cancel := context.WithTimeout(c.ctx, time.Duration(c.set.Check))
	defer cancel()
	return c.pinned.Head(ctx, height, hash)
}

func (c *Core) sets(height uint64) ([]fresh.Signer, bool) {
	anchors, ok := c.l.AnchorsAfter(height)
	if !ok {
		return nil, false
	}
	return anchortls.Signers(c.l.State(), anchors)
}

func (c *Core) snapshotSources() ([]*follow.HTTPBlocks, func(), error) {
	n, s := c.net, &c.set
	st, err := n.Genesis.State()
	if err != nil {
		return nil, nil, err
	}
	keys, err := anchortls.Anchors(st)
	if err != nil {
		return nil, nil, err
	}
	keys = anchortls.With(keys, c.pins)
	client := anchortls.NewClient(anchortls.Client(n.ChainID(), func() ([]fresh.Anchor, error) { return keys, nil }, time.Now),
		anchortls.Options{MaxHeader: int64(s.MaxHeader), HeaderTimeout: time.Duration(s.Blocks)})
	var srcs []*follow.HTTPBlocks
	for _, u := range n.URLs() {
		src, err := follow.NewHTTPBlocks(u, client, time.Duration(s.Blocks), s.MaxAnswer)
		if err != nil {
			client.CloseIdleConnections()
			return nil, nil, err
		}
		srcs = append(srcs, src)
	}
	return srcs, client.CloseIdleConnections, nil
}

func (c *Core) stranded(from uint64) bool {
	srcs, done, err := c.snapshotSources()
	if err != nil {
		return false
	}
	defer done()
	return follow.Stranded(c.ctx, srcs, from)
}

func (c *Core) boot(r *root) bool {
	dir := filepath.Join(c.dir, ledgerDir)
	if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
		return false
	}
	n, s := c.net, &c.set
	blocks, done, err := c.snapshotSources()
	if err != nil {
		return false
	}
	defer done()
	srcs := make([]follow.SnapshotSource, len(blocks))
	for i, b := range blocks {
		srcs[i] = b
	}
	trust := trustFor(n, r.trust, 0)
	b := follow.Boot{Dir: dir, Genesis: &n.Genesis, Root: trust, Sources: srcs, Now: time.Now,
		Trust: time.Duration(s.TrustPeriod), Drift: time.Duration(s.ClockDrift), Max: uint64(s.MaxSnapshot), Threads: min(4, runtime.GOMAXPROCS(0))}
	ctx, cancel := context.WithTimeout(c.ctx, time.Duration(s.SnapshotFor))
	defer cancel()
	begin := time.Now()
	h, err := b.Run(ctx)
	if err != nil {
		c.log.Warn("not started from a snapshot; the ledger is replayed from the genesis", "err", err)
		return true
	}
	r.trust = trust
	if err := saveRoot(c.dir, r); err != nil {
		c.log.Warn("saving the trusted block", "err", err)
	}
	c.log.Info("started from a snapshot", "height", h, "trusted", trust.Height, "took", time.Since(begin))
	return true
}

func (c *Core) assemble(open OpenTUN, bind conn.Bind, clk Clock, k *keys.Keys) error {
	s := &c.set
	now := func() time.Time { return c.gate.Now() }
	chainID := c.net.ChainID()
	c.client = c.anchorClient()
	c.fc = anchortls.WithTimeout(c.client, time.Duration(s.Freshness.Timeout))
	r := roster.Build(c.l.State(), c.entry, c.relayPort)
	sources, asked, err := c.links(&r)
	if err != nil {
		return err
	}
	c.roster.Store(&r)
	c.rostered = c.l.Height()
	relays := r.Relays()
	c.relayList.Store(&relays)
	if c.pinned, err = follow.NewPinned(c.l, c.trust, sources, now, time.Duration(s.TrustPeriod), time.Duration(s.ClockDrift)); err != nil {
		return err
	}
	c.pinned.SetLog(c.log)
	c.pinned.SetWitness(time.Duration(s.Witness))
	c.server = reach.New(c.serverConfig(&r))
	if c.gate, err = gate.New(gate.Config{ChainID: chainID, Rule: s.Freshness.Rule(s.TrustPeriod), Timeout: time.Duration(s.Freshness.Timeout), SavePath: filepath.Join(c.dir, freshFile), Trusted: uint64(max(c.net.TrustHeight, 0)), Drift: time.Duration(s.ClockDrift),
		Log: c.log, LogEvery: time.Duration(s.Freshness.LogEvery)},
		asked, c.check, c.sets, clk, time.Now); err != nil {
		return err
	}
	c.pinned.SetBase(c.gate.Granted)
	c.pinned.SetLive(c.gate.Live)
	if c.gate.Damaged() {
		c.log.Warn("the saved freshness round is damaged; starting stale")
	}
	start := time.Now()
	fs := &s.Filter
	flt, err := filter.New(filter.Config{Capacity: fs.Capacity, PerPeer: fs.PerPeer, IdleTCP: time.Duration(fs.IdleTCP), IdleUDP: time.Duration(fs.IdleUDP),
		IdleICMP: time.Duration(fs.IdleICMP), Fragments: fs.Frags, FragPeer: fs.FragPeer, FragIdle: time.Duration(fs.FragIdle)},
		func() int64 { return int64(time.Since(start)) })
	if err != nil {
		return err
	}
	td, err := open(s.MTU)
	if err != nil {
		return err
	}
	c.ends = &endpoints{}
	c.ends.at.Store(&serverAt{at: c.net.Endpoint.String()})
	wg := tunnel.ErrorLogger()
	wg.Errorf = func(format string, args ...any) {
		line := fmt.Sprintf(format, args...)
		if v := c.devices.Load(); v != nil {
			line = v.Named(line)
		}
		c.log.Warn(line)
	}
	c.bind = reflex.NewBind(bind, reflex.PacketSize(s.MTU))
	params := &c.net.Genesis.Params
	c.res = newResolver(c.ctx, params.NetworkPrefix, params.NetworkName.Bytes(), s, c.choice.chosen)
	c.tap = newTap(td, s.MTU, tapFrames, c.res)
	if c.tun, err = tunnel.New(c.tap, c.bind, tunnel.Config{PrivateKey: k.WireGuard, Retry: time.Duration(s.Retry)}, flt, c.ends, wg); err != nil {
		c.tap.Close()
		return err
	}
	src, err := daemon.NewLedger(c.l, c.node.ID(), uint32(time.Duration(s.DNSTTL)/time.Second), c.choice)
	if err != nil {
		c.tun.Close()
		return err
	}
	c.inst = &installer{t: c.tun, l: c.l, server: c.net.Server.ID(), ends: c.ends, via: c.relay, bind: c.bind, choice: c.choice,
		view: &c.view, peers: &c.devices, ipv4: &c.ipv4, kick: c.poke, mu: c.applied, changed: c.changed, installed: &c.installed, res: c.res, ttl: uint32(time.Duration(s.DNSTTL) / time.Second)}
	inst := daemon.Install{Installer: c.inst}
	lp := &s.Loop
	if c.d, err = daemon.New(daemon.Config{Tick: time.Duration(lp.Tick), Sweep: time.Duration(lp.Sweep), Step: time.Duration(lp.Step)},
		src, follower{stepper{c.pinned}, &rounds{g: c.gate, settle: c.settle, force: &c.force, now: time.Now, base: time.Duration(s.RoundRetry), most: time.Duration(s.Freshness.TTL) / 2}}, inst, flt, c.log); err != nil {
		c.tun.Close()
		return err
	}
	return nil
}

func (c *Core) run(ctx context.Context) {
	defer c.changed.notify()
	defer close(c.done)
	err := c.d.Run(ctx)
	if err != nil && !errors.Is(err, context.Canceled) {
		c.failure.Store(&failed{msg: err.Error(), code: follow.Code(err)})
		c.log.Error("stopped", "err", err)
	}
}

func (c *Core) Stop() {
	c.stop.Do(func() {
		c.life.Lock()
		defer c.life.Unlock()
		c.stopped.Store(true)
		c.cancel()
		<-c.done
		<-c.looped
		<-c.served
		c.tun.Close()
		c.client.CloseIdleConnections()
		c.logs.close()
	})
}

func (c *Core) Wake() {
	c.life.RLock()
	defer c.life.RUnlock()
	if c.stopped.Load() {
		return
	}
	c.d.Lapse()
	c.reround.Store(true)
	c.force.Store(true)
	c.d.Wake()
	c.poke()
}

func (c *Core) PathChanged() {
	c.life.RLock()
	defer c.life.RUnlock()
	if c.stopped.Load() {
		return
	}
	if err := c.tun.Rebind(); err != nil {
		c.log.Warn("rebinding the tunnel's sockets", "err", err)
	}
	c.client.CloseIdleConnections()
	c.reround.Store(true)
	c.force.Store(true)
	c.d.Wake()
	c.poke()
}

func (c *Core) SetSystemDNS(list []string) {
	if dropped := c.res.setSystem(list); len(dropped) > 0 {
		c.log.Warn("system resolvers not used", "addresses", dropped)
	}
	c.changed.notify()
}

func (c *Core) Reload() error {
	c.life.RLock()
	defer c.life.RUnlock()
	if c.stopped.Load() {
		return ErrStopped
	}
	err := c.choice.load()
	select {
	case <-c.done:
		return err
	default:
	}
	ctx, cancel := context.WithTimeout(c.ctx, time.Duration(c.set.ReloadWait))
	defer cancel()
	if e := c.d.Do(ctx, func() { c.choice.Choice() }); e != nil {
		c.log.Warn("the chosen gateways wait for the next plan", "err", e)
	}
	c.d.Wake()
	return err
}

func (c *Core) anchorClient() *http.Client {
	now := func() time.Time { return c.gate.Now() }
	return anchortls.NewClient(anchortls.Client(c.net.ChainID(), c.tlsKeys, now),
		anchortls.Options{IdleConns: 2, IdleTimeout: time.Minute, MaxHeader: int64(c.set.MaxHeader), HeaderTimeout: time.Duration(c.set.Blocks)})
}

func (c *Core) tlsKeys() ([]fresh.Anchor, error) { return *c.anchors.Load(), nil }

func (c *Core) publish(trusted bool) error {
	set, err := anchortls.Anchors(c.l.State())
	if err != nil {
		return err
	}
	if !trusted {
		set = anchortls.With(set, c.pins)
	}
	c.anchors.Store(&set)
	return nil
}

func relayPortOf(n *bundle.Network, fallback uint16) uint16 {
	if p := n.RelayPort(); p != 0 {
		return p
	}
	return fallback
}

func bootOf(n *bundle.Network) []roster.Boot {
	out := make([]roster.Boot, len(n.Anchors))
	for i := range n.Anchors {
		out[i] = roster.Boot{URL: n.Anchors[i].URL, Relay: n.Anchors[i].Relay}
	}
	return out
}

func (c *Core) links(r *roster.Roster) ([]follow.Through, []gate.Entry, error) {
	s := &c.set
	sources := make([]follow.Through, 0, len(r.Entries))
	asked := make([]gate.Entry, 0, len(r.Entries))
	for i := range r.Entries {
		e := &r.Entries[i]
		blocks, err := follow.NewHTTPBlocks(e.URL, c.client, time.Duration(s.Blocks), s.MaxAnswer)
		if err != nil {
			return nil, nil, err
		}
		sources = append(sources, blocks)
		asked = append(asked, gate.Entry{Name: e.URL, Anchor: e.Anchor, Endpoint: gate.NewHTTP(e.URL, c.fc)})
	}
	return sources, asked, nil
}

func (c *Core) rebuild() error {
	r := roster.Build(c.l.State(), c.entry, c.relayPort)
	if old := c.roster.Load(); r.Same(old) {
		return nil
	} else if r.Ignored > 0 && old != nil && old.Ignored == 0 {
		c.log.Warn("the anchors of the network package are not used: every anchor of the set has an address in the state", "packaged", r.Ignored)
	}
	sources, asked, err := c.links(&r)
	if err != nil {
		return err
	}
	if err := c.pinned.SetSources(sources, nil); err != nil {
		return err
	}
	c.gate.SetEndpoints(asked)
	c.server.SetAnchors(serverAnchors(&r, c.client))
	c.setRelays(r.Relays())
	c.roster.Store(&r)
	c.log.Info("the anchors changed", "anchors", r.URLs())
	return nil
}

func (c *Core) setRelays(next []netip.AddrPort) {
	if slices.Equal(next, c.relayAddrs()) {
		return
	}
	c.applied.Lock()
	defer c.applied.Unlock()
	cur := c.relay()
	c.relayList.Store(&next)
	c.relayAt.Store(int32(max(slices.Index(next, cur), 0)))
	if c.inst != nil {
		c.inst.retarget(c.relay())
	}
	c.poke()
}

func (c *Core) relayAddrs() []netip.AddrPort {
	if p := c.relayList.Load(); p != nil {
		return *p
	}
	return nil
}

func (c *Core) settle() error {
	st, _ := c.pinned.Standing()
	trusted := st == follow.Trusted
	err := c.reroster(trusted)
	if trusted {
		c.keepHead()
	}
	c.noteTimed(c.gate.Timed())
	return err
}

func (c *Core) noteTimed(timed bool) {
	if timed && !c.timed {
		c.client.CloseIdleConnections()
	}
	c.timed = timed
}

func (c *Core) reroster(trusted bool) error {
	h := c.l.Height()
	if h == c.rostered && trusted == c.unpinned {
		return nil
	}
	if err := c.publish(trusted); err != nil {
		return fmt.Errorf("anchor keys: %w", err)
	}
	if err := c.rebuild(); err != nil {
		return fmt.Errorf("anchors: %w", err)
	}
	c.rostered, c.unpinned = h, trusted
	return nil
}

func (c *Core) keepHead() {
	last := c.pinned.Last()
	if last.Height == 0 || int64(c.l.Height()) != last.Height {
		return
	}
	c.head.Store(&last)
	if last == c.root.trust {
		return
	}
	next := root{identity: c.root.identity, trust: last}
	if err := saveRoot(c.dir, &next); err != nil {
		c.log.Warn("saving the trusted head", "err", err)
		return
	}
	c.root = next
}

type rounds struct {
	g       daemon.Gate
	settle  func() error
	force   *atomic.Bool
	now     func() time.Time
	base    time.Duration
	most    time.Duration
	wait    time.Duration
	retryAt time.Time
}

func (r *rounds) Due(applied uint64) bool {
	retry := !r.retryAt.IsZero() && !r.now().Before(r.retryAt)
	return r.force.Swap(false) || retry || r.g.Due(applied)
}

func (r *rounds) Fresh() bool { return r.g.Fresh() }

func (r *rounds) Round(ctx context.Context, anchors []fresh.Anchor, height func() uint64) (bool, error) {
	ok, err := r.g.Round(ctx, anchors, height)
	err = errors.Join(err, r.settle())
	if ok {
		r.wait, r.retryAt = 0, time.Time{}
	} else {
		r.wait = min(max(2*r.wait, r.base), r.most)
		r.retryAt = r.now().Add(r.wait)
	}
	return ok, err
}

type follower struct {
	stepper
	*rounds
}

type stepper struct{ p *follow.Pinned }

func (s stepper) Step(context.Context) (bool, error) {
	if st, err := s.p.Standing(); st == follow.Refused {
		return false, err
	}
	return false, nil
}

type gatewayPeer struct {
	wg     [32]byte
	node   op.KeyID
	target string
}

type endpoints struct {
	key      atomic.Pointer[[32]byte]
	at       atomic.Pointer[serverAt]
	gateways atomic.Pointer[[]gatewayPeer]
}

func (e *endpoints) server() string { return e.at.Load().at }

func (e *endpoints) Endpoint(key *[32]byte) (string, bool) {
	if s := e.key.Load(); s != nil && *s == *key {
		return e.server(), true
	}
	if g := e.gateways.Load(); g != nil {
		for i := range *g {
			if (*g)[i].wg == *key {
				return (*g)[i].target, true
			}
		}
	}
	return "", false
}

func (e *endpoints) relayed() []gatewayPeer {
	if g := e.gateways.Load(); g != nil {
		return *g
	}
	return nil
}

type installer struct {
	t         *tunnel.Tunnel
	l         *ledger.Ledger
	server    op.KeyID
	ends      *endpoints
	via       func() netip.AddrPort
	bind      *reflex.Bind
	choice    *choices
	view      *atomic.Pointer[view]
	peers     *atomic.Pointer[peerview.View]
	ipv4      *atomic.Pointer[netip.Addr]
	kick      func()
	mu        *sync.Mutex
	changed   *change
	installed *atomic.Bool
	res       *resolver
	ttl       uint32
	routed    []gatewayPeer
}

func (i *installer) Apply(c *dataplane.Config, p filter.Policy) error {
	s, tbl := i.l.State(), i.l.Chain().Table()
	id := func(f state.FID) op.KeyID { return s.Key(s.Node(f).Key).ID }
	srv := serverKey(c.Peers, id, i.server)
	i.ends.key.Store(srv)
	i.mu.Lock()
	defer i.mu.Unlock()
	defer i.changed.notify()
	i.routed = routedPeers(c.Peers, id, srv)
	had := len(i.ends.relayed()) > 0
	gws := i.target(i.via())
	v4 := netip.Addr{}
	if c.HasIPv4 {
		v4 = netip.AddrFrom4(c.IPv4)
	}
	i.ipv4.Store(&v4)
	choice, _ := i.choice.Choice()
	e, _ := i.choice.current()
	i.view.Store(newView(s, tbl, c, e, i.choice.max))
	table := dns.Build(s, c, i.ttl)
	i.res.table.Store(table)
	i.peers.Store(peerview.New(c, table, i.l.Version()))
	if err := i.t.Apply(c, p); err != nil {
		i.installed.Store(false)
		i.res.up.Store(nil)
		i.ends.gateways.Store(nil)
		if had {
			i.kick()
		}
		return err
	}
	i.res.up.Store(gatewayDNS(s, tbl, c, choice))
	i.installed.Store(true)
	if had != (len(gws) > 0) {
		i.kick()
	}
	return nil
}

func (i *installer) target(via netip.AddrPort) []gatewayPeer {
	gws := withTargets(i.routed, via)
	i.ends.gateways.Store(&gws)
	if via.IsValid() {
		keep := make(map[op.KeyID]sig.PublicKey, len(gws))
		for j := range gws {
			keep[gws[j].node] = sig.PublicKey{}
		}
		i.bind.KeepRelays(keep)
	}
	return gws
}

func (i *installer) retarget(via netip.AddrPort) {
	if i.installed.Load() {
		i.target(via)
	}
}

func routedPeers(peers []dataplane.Peer, id func(state.FID) op.KeyID, server *[32]byte) []gatewayPeer {
	var out []gatewayPeer
	for j := range peers {
		p := &peers[j]
		if len(p.Routes) == 0 || server != nil && *server == p.WireGuard {
			continue
		}
		out = append(out, gatewayPeer{wg: p.WireGuard, node: id(p.Node)})
	}
	return out
}

func withTargets(routed []gatewayPeer, via netip.AddrPort) []gatewayPeer {
	if !via.IsValid() {
		return nil
	}
	out := slices.Clone(routed)
	for j := range out {
		out[j].target = relay.Target(via, &out[j].node)
	}
	return out
}

func serverKey(peers []dataplane.Peer, id func(state.FID) op.KeyID, server op.KeyID) *[32]byte {
	for j := range peers {
		if id(peers[j].Node) == server {
			wg := peers[j].WireGuard
			return &wg
		}
	}
	return nil
}

func (i *installer) Stale() {
	i.mu.Lock()
	defer i.mu.Unlock()
	had := len(i.ends.relayed()) > 0
	i.installed.Store(false)
	i.ends.gateways.Store(nil)
	i.res.table.Store(nil)
	i.res.up.Store(nil)
	i.t.Stale()
	if had {
		i.kick()
	}
}

type Status struct {
	Running     bool             `json:"running"`
	Error       string           `json:"error,omitempty"`
	Code        string           `json:"code,omitempty"`
	Fresh       bool             `json:"fresh"`
	Up          bool             `json:"up"`
	Peers       int              `json:"peers"`
	Devices     []statusd.Peer   `json:"devices"`
	Anchors     []statusd.Anchor `json:"anchors"`
	FreshLeft   int64            `json:"fresh_left"`
	LastRound   int64            `json:"last_round"`
	RoundOK     bool             `json:"round_ok"`
	Version     string           `json:"version"`
	Protocol    uint64           `json:"protocol"`
	Height      uint64           `json:"height"`
	Trusted     int64            `json:"trusted_height"`
	TrustedHash string           `json:"trusted_hash,omitempty"`
	Standing    string           `json:"standing"`
	Refusal     string           `json:"refusal,omitempty"`
	Conflicts   uint64           `json:"conflicts"`
	Node        string           `json:"node"`
	WireGuard   string           `json:"wireguard"`
	Address     string           `json:"address"`
	Server      string           `json:"server"`
	ServerAt    string           `json:"server_endpoint"`
	ServerFrom  string           `json:"server_endpoint_from"`
	ServerSeen  int64            `json:"server_looked_at,omitempty"`
	IPv4        string           `json:"ipv4,omitempty"`
	Relay       string           `json:"relay,omitempty"`
	Registered  bool             `json:"relay_registered"`
	Routes      []Route          `json:"routes"`
	Gateways    []Gateway        `json:"gateways"`
	RoutesError string           `json:"routes_error,omitempty"`
	DNS         string           `json:"dns"`
	DNSAddress  string           `json:"dns_address"`
	DNSServers  []string         `json:"dns_servers,omitempty"`
	DNSGateway  *GatewayDNS      `json:"dns_gateway,omitempty"`
	Heap        uint64           `json:"heap_bytes"`
	Memory      uint64           `json:"go_memory_bytes"`
	Goroutines  uint64           `json:"goroutines"`
	Log         []string         `json:"log"`
}

var standings = [...]string{follow.Pending: "pending", follow.Trusted: "trusted", follow.Refused: "refused"}

func (c *Core) Status() Status {
	ds := c.d.Status()
	node, wg := c.node, c.wg
	st := Status{Running: !c.stopped.Load(), Fresh: c.gate.Fresh(), Up: c.installed.Load(), Peers: ds.Peers, Height: ds.Height, Conflicts: c.pinned.Conflicts(),
		Node: nodeString(node), WireGuard: hex.EncodeToString(wg[:]), Address: netip.AddrFrom16(dataplane.Address(c.net.Genesis.Params.NetworkPrefix, node.Bytes)).String(),
		Server: c.net.Address.String(), Log: c.logs.snapshot()}
	select {
	case <-c.done:
		st.Running = false
	default:
	}
	if ds.Code == "expired" {
		st.Code = ds.Code
	}
	if f := c.failure.Load(); f != nil {
		st.Error, st.Code = f.msg, f.code
	}
	standing, refusal := c.pinned.Standing()
	st.Standing = standings[standing]
	if refusal != nil {
		st.Refusal, st.Code = refusal.Error(), refusedCode(refusal)
	}
	if h := c.head.Load(); h != nil {
		st.Trusted, st.TrustedHash = h.Height, hex.EncodeToString(h.Hash[:])
	}
	if a := c.ipv4.Load(); a != nil && a.IsValid() {
		st.IPv4 = a.String()
	}
	if s := c.ends.at.Load(); s != nil {
		st.ServerAt, st.ServerFrom = s.at, "package"
		if s.anchor {
			st.ServerFrom = "anchor"
		}
	}
	if l := c.looked.Load(); l != nil {
		st.ServerSeen = l.at
	}
	if r := c.relay(); r.IsValid() {
		st.Relay, st.Registered = r.String(), c.registered.Load() && len(c.ends.relayed()) > 0
	}
	e, file := c.choice.current()
	st.Routes, st.Gateways = c.view.Load().status(e, file)
	if st.RoutesError = c.choice.failure(); st.RoutesError == "" && e.err != nil {
		st.RoutesError = e.err.Error()
	}
	st.DNS, st.DNSServers = c.res.mode()
	st.DNSGateway = c.res.gatewayStats()
	st.DNSAddress = VirtualDNS(c.net.Genesis.Params.NetworkPrefix).String()
	st.Version, st.FreshLeft = buildinfo.Revision(), int64(c.gate.Left().Seconds())
	if at, ok := c.gate.LastRound(); !at.IsZero() {
		st.LastRound, st.RoundOK = at.Unix(), ok
	}
	st.Anchors = statusd.Anchors(c.gate.Tries(nil))
	st.Devices = []statusd.Peer{}
	if v := c.devices.Load(); v != nil {
		st.Protocol = v.Protocol
		if st.Up {
			stats, _ := c.tun.Stats(nil)
			st.Devices = v.Peers(stats, time.Now(), time.Duration(c.set.Online))
		}
	}
	st.Heap, st.Memory, st.Goroutines = Memory()
	return st
}

func Memory() (heap, total, goroutines uint64) {
	m := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}, {Name: "/memory/classes/total:bytes"}, {Name: "/sched/goroutines:goroutines"}}
	metrics.Read(m)
	for i := range m {
		if m[i].Value.Kind() != metrics.KindUint64 {
			return 0, 0, 0
		}
	}
	return m[0].Value.Uint64(), m[1].Value.Uint64(), m[2].Value.Uint64()
}

func nodeString(k op.PubKey) string {
	g := genesis.KeyOf(k)
	return g.Alg + ":" + g.Public
}

type failed struct {
	msg, code string
}

func refusedCode(err error) string {
	if c := follow.Code(err); c != "failed" {
		return c
	}
	return "refused"
}

func (c *Core) relay() netip.AddrPort {
	list := c.relayAddrs()
	if len(list) == 0 {
		return netip.AddrPort{}
	}
	return list[int(c.relayAt.Load())%len(list)]
}

func (c *Core) nextRelay() {
	c.applied.Lock()
	defer c.applied.Unlock()
	if n := len(c.relayAddrs()); n > 0 {
		c.relayAt.Store((c.relayAt.Load() + 1) % int32(n))
	}
	via := c.relay()
	if p := c.ends.gateways.Load(); p != nil {
		gws := slices.Clone(*p)
		for j := range gws {
			gws[j].target = relay.Target(via, &gws[j].node)
		}
		c.ends.gateways.Store(&gws)
	}
}

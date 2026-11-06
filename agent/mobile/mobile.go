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
	"sync"
	"sync/atomic"
	"time"

	"github.com/crn4/writ/agent/clock"
	"github.com/crn4/writ/agent/daemon"
	"github.com/crn4/writ/agent/follow"
	"github.com/crn4/writ/agent/gate"
	"github.com/crn4/writ/agent/keys"
	"github.com/crn4/writ/agent/tunnel"
	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/bundle"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/filter"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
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

type system struct{}

func (system) Seconds() (uint64, error)    { return clock.Seconds() }
func (system) Boot() (fresh.BootID, error) { return clock.Boot() }

type OpenTUN func(mtu int) (tun.Device, error)

type Core struct {
	net     *bundle.Network
	node    op.PubKey
	wg      [32]byte
	ctx     context.Context
	dir     string
	set     Settings
	log     *slog.Logger
	logs    *ring
	l       *ledger.Ledger
	pinned  *follow.Pinned
	gate    *gate.Gate
	tun     *tunnel.Tunnel
	d       *daemon.Daemon[daemon.Plan]
	ends    *endpoints
	http    *http.Transport
	pins    []fresh.Anchor
	anchors atomic.Pointer[[]fresh.Anchor]
	root    root
	head    atomic.Pointer[follow.Trust]
	force   atomic.Bool
	stopped atomic.Bool
	life    sync.RWMutex
	failure atomic.Pointer[string]
	cancel  context.CancelFunc
	done    chan struct{}
	stop    sync.Once
}

func Start(dir string, rawBundle, rawKeys []byte, open OpenTUN) (*Core, error) {
	return start(dir, rawBundle, rawKeys, open, conn.NewStdNetBind(), system{})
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
	c := &Core{net: n, node: k.NodePublic(), wg: k.WireGuardPublic(), dir: dir, set: set, logs: newRing(set.LogLines), done: make(chan struct{})}
	c.ctx, c.cancel = context.WithCancel(context.Background())
	defer func() {
		if err != nil {
			c.cancel()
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
		c.log.Info("a new ledger for this network package and these keys", "trusted", r.trust.Height)
	}
	c.root = r
	if c.l, err = openLedger(filepath.Join(dir, ledgerDir), &n.Genesis); err != nil {
		return nil, err
	}
	if cut := c.l.Cut(); cut > 0 {
		c.log.Warn("the ledger's last record was torn and is cut", "bytes", cut, "height", c.l.Height())
	}
	if int64(c.l.Height()) == r.trust.Height {
		c.head.Store(&r.trust)
	}
	if err = c.publish(); err != nil {
		return nil, err
	}
	if err = c.assemble(open, bind, clk, k); err != nil {
		return nil, err
	}
	go c.run(c.ctx)
	return c, nil
}

func (c *Core) check(height uint64, hash [32]byte) (fresh.Head, error) {
	ctx, cancel := context.WithTimeout(c.ctx, time.Duration(c.set.Check))
	defer cancel()
	return c.pinned.Head(ctx, height, hash)
}

func refuseRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

func (c *Core) assemble(open OpenTUN, bind conn.Bind, clk Clock, k *keys.Keys) error {
	s := &c.set
	now := func() time.Time {
		if g := c.gate; g != nil {
			return g.Now()
		}
		return time.Now()
	}
	chainID := c.net.ChainID()
	c.http = &http.Transport{TLSClientConfig: anchortls.Client(chainID, c.tlsKeys, now), MaxIdleConnsPerHost: 2, IdleConnTimeout: time.Minute,
		MaxResponseHeaderBytes: int64(s.MaxHeader), ResponseHeaderTimeout: time.Duration(s.Blocks)}
	client := &http.Client{Transport: c.http, CheckRedirect: refuseRedirect}
	blocks, err := follow.NewHTTPBlocks(c.net.URL, client, time.Duration(s.Blocks), s.MaxAnswer)
	if err != nil {
		return err
	}
	if c.pinned, err = follow.NewPinned(c.l, c.root.trust, []follow.Through{blocks}, now, time.Duration(s.TrustPeriod)); err != nil {
		return err
	}
	c.pinned.SetLog(c.log)
	fc := &http.Client{Transport: c.http, Timeout: time.Duration(s.Freshness.Timeout), CheckRedirect: refuseRedirect}
	if c.gate, err = gate.New(gate.Config{ChainID: chainID, Params: s.fresh(), Timeout: time.Duration(s.Freshness.Timeout), SavePath: filepath.Join(c.dir, freshFile)},
		[]gate.Endpoint{gate.NewHTTP(c.net.URL, fc)}, c.check, clk, time.Now); err != nil {
		return err
	}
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
	c.ends = &endpoints{at: c.net.Endpoint.String()}
	wg := device.NewLogger(device.LogLevelError, "wireguard: ")
	wg.Errorf = func(format string, args ...any) { c.log.Warn(fmt.Sprintf(format, args...)) }
	if c.tun, err = tunnel.New(td, bind, tunnel.Config{PrivateKey: k.WireGuard, Retry: time.Duration(s.Retry)}, flt, c.ends, wg); err != nil {
		td.Close()
		return err
	}
	src, err := daemon.NewLedger(c.l, c.node.ID(), uint32(time.Duration(s.DNSTTL)/time.Second), noChoice{})
	if err != nil {
		c.tun.Close()
		return err
	}
	inst := daemon.Install{Installer: &installer{t: c.tun, l: c.l, server: c.net.Server.ID(), ends: c.ends}}
	lp := &s.Loop
	if c.d, err = daemon.New(daemon.Config{Tick: time.Duration(lp.Tick), Sweep: time.Duration(lp.Sweep), Step: time.Duration(lp.Step)},
		src, stepper{c.pinned}, &rounds{g: c.gate, settle: c.settle, force: &c.force, now: time.Now, base: time.Duration(s.RoundRetry), most: time.Duration(s.Freshness.TTL) / 2}, inst, flt, c.log); err != nil {
		c.tun.Close()
		return err
	}
	return nil
}

func (c *Core) run(ctx context.Context) {
	defer close(c.done)
	err := c.d.Run(ctx)
	if err != nil && !errors.Is(err, context.Canceled) {
		msg := err.Error()
		c.failure.Store(&msg)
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
		c.tun.Close()
		c.http.CloseIdleConnections()
	})
}

func (c *Core) Wake() {
	c.life.RLock()
	defer c.life.RUnlock()
	if c.stopped.Load() {
		return
	}
	c.d.Lapse()
	c.force.Store(true)
	c.d.Wake()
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
	c.http.CloseIdleConnections()
	c.force.Store(true)
	c.d.Wake()
}

func (c *Core) tlsKeys() ([]fresh.Anchor, error) { return *c.anchors.Load(), nil }

func (c *Core) publish() error {
	set, err := anchortls.Anchors(c.l.State())
	if err != nil {
		return err
	}
	k := anchortls.With(set, c.pins)
	c.anchors.Store(&k)
	return nil
}

func (c *Core) settle() {
	if err := c.publish(); err != nil {
		c.log.Warn("anchor keys", "err", err)
	}
	if st, _ := c.pinned.Standing(); st != follow.Trusted {
		return
	}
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
	settle  func()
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
	r.settle()
	if ok {
		r.wait, r.retryAt = 0, time.Time{}
	} else {
		r.wait = min(max(2*r.wait, r.base), r.most)
		r.retryAt = r.now().Add(r.wait)
	}
	return ok, err
}

type stepper struct{ p *follow.Pinned }

func (s stepper) Step(context.Context) (bool, error) {
	if st, err := s.p.Standing(); st == follow.Refused {
		return false, err
	}
	return false, nil
}

type noChoice struct{}

func (noChoice) Choice() ([]dataplane.Choice, uint64) { return nil, 0 }

type endpoints struct {
	server atomic.Pointer[[32]byte]
	at     string
}

func (e *endpoints) Endpoint(key *[32]byte) (string, bool) {
	if s := e.server.Load(); s != nil && *s == *key {
		return e.at, true
	}
	return "", false
}

type installer struct {
	t      *tunnel.Tunnel
	l      *ledger.Ledger
	server op.KeyID
	ends   *endpoints
}

func (i *installer) Apply(c *dataplane.Config, p filter.Policy) error {
	s := i.l.State()
	i.ends.server.Store(serverKey(c.Peers, func(f state.FID) op.KeyID { return s.Key(s.Node(f).Key).ID }, i.server))
	return i.t.Apply(c, p)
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

func (i *installer) Stale() { i.t.Stale() }

type Status struct {
	Running     bool     `json:"running"`
	Error       string   `json:"error,omitempty"`
	Fresh       bool     `json:"fresh"`
	Up          bool     `json:"up"`
	Peers       int      `json:"peers"`
	Height      uint64   `json:"height"`
	Trusted     int64    `json:"trusted_height"`
	TrustedHash string   `json:"trusted_hash,omitempty"`
	Standing    string   `json:"standing"`
	Refusal     string   `json:"refusal,omitempty"`
	Conflicts   uint64   `json:"conflicts"`
	Node        string   `json:"node"`
	WireGuard   string   `json:"wireguard"`
	Address     string   `json:"address"`
	Server      string   `json:"server"`
	Heap        uint64   `json:"heap_bytes"`
	Memory      uint64   `json:"go_memory_bytes"`
	Goroutines  uint64   `json:"goroutines"`
	Log         []string `json:"log"`
}

var standings = [...]string{follow.Pending: "pending", follow.Trusted: "trusted", follow.Refused: "refused"}

func (c *Core) Status() Status {
	ds := c.d.Status()
	node, wg := c.node, c.wg
	st := Status{Running: !c.stopped.Load(), Fresh: ds.Fresh, Up: ds.Up, Peers: ds.Peers, Height: ds.Height, Conflicts: c.pinned.Conflicts(),
		Node: nodeString(node), WireGuard: hex.EncodeToString(wg[:]), Address: netip.AddrFrom16(dataplane.Address(c.net.Genesis.Params.NetworkPrefix, node.Bytes)).String(),
		Server: c.net.Address.String(), Log: c.logs.snapshot()}
	select {
	case <-c.done:
		st.Running = false
	default:
	}
	if f := c.failure.Load(); f != nil {
		st.Error = *f
	}
	standing, refusal := c.pinned.Standing()
	st.Standing = standings[standing]
	if refusal != nil {
		st.Refusal = refusal.Error()
	}
	if h := c.head.Load(); h != nil {
		st.Trusted, st.TrustedHash = h.Height, hex.EncodeToString(h.Hash[:])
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

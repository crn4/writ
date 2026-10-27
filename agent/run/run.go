package run

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"time"

	"github.com/crn4/writ/agent/clock"
	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/control"
	"github.com/crn4/writ/agent/daemon"
	"github.com/crn4/writ/agent/follow"
	"github.com/crn4/writ/agent/gate"
	"github.com/crn4/writ/agent/keys"
	"github.com/crn4/writ/agent/reach"
	"github.com/crn4/writ/agent/reflex"
	"github.com/crn4/writ/agent/tunnel"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/draft"
	"github.com/crn4/writ/filter"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/state"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

const callTimeout = 10 * time.Second

var (
	ErrGenesis  = errors.New("agent: the ledger was made from another genesis")
	ErrForeign  = errors.New("agent: not an operation this node signs")
	ErrEnrolled = errors.New("agent: this node key is already in the state")
	ErrPartial  = errors.New("agent: the ledger directory has no genesis; remove it to start anew")
)

type system struct{}

func (system) Seconds() (uint64, error)    { return clock.Seconds() }
func (system) Boot() (fresh.BootID, error) { return clock.Boot() }

type Agent struct {
	cfg     config.Config
	keys    *keys.Keys
	chainID []byte
	l       *ledger.Ledger
	light   *follow.Light
	tun     *tunnel.Tunnel
	d       *daemon.Daemon
	ctl     *control.Server
	log     *slog.Logger
	src     *daemon.Ledger
	book    reach.Book
	reach   *reach.Worker
	port    uint16
	bind    *reflex.Bind
	reflect []netip.AddrPort
	sym     atomic.Bool
}

func Genesis(path string) (*genesis.Genesis, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	g, err := genesis.Parse(b)
	if err != nil {
		return nil, err
	}
	return &g, nil
}

func openLedger(dir string, g *genesis.Genesis) (*ledger.Ledger, error) {
	if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
		if err := ledger.Init(dir, g); err != nil {
			return nil, err
		}
	} else if _, err := os.Stat(filepath.Join(dir, ledger.GenesisFile)); errors.Is(err, fs.ErrNotExist) {
		return nil, ErrPartial
	}
	l, err := ledger.Open(dir, fold.Ed25519P256{})
	if err != nil {
		return nil, err
	}
	lg := l.Genesis()
	have, err1 := genesis.Marshal(&lg)
	want, err2 := genesis.Marshal(g)
	if err1 != nil || err2 != nil || !bytes.Equal(have, want) {
		return nil, ErrGenesis
	}
	return l, nil
}

type addressed struct {
	daemon.Tunnel
	assign func(netip.Addr) error
	v6, v4 bool
}

func (t *addressed) Apply(c *dataplane.Config, p filter.Policy) error {
	if t.assign != nil && !t.v6 {
		if err := t.assign(netip.AddrFrom16(c.IPv6)); err != nil {
			return err
		}
		t.v6 = true
	}
	if t.assign != nil && c.HasIPv4 && !t.v4 {
		if err := t.assign(netip.AddrFrom4(c.IPv4)); err != nil {
			return err
		}
		t.v4 = true
	}
	return t.Tunnel.Apply(c, p)
}

func Open(cfg config.Config, k *keys.Keys, td tun.Device, bind conn.Bind, log *slog.Logger, assign func(netip.Addr) error) (*Agent, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	g, err := Genesis(cfg.Genesis)
	if err != nil {
		return nil, err
	}
	l, err := openLedger(cfg.Ledger(), g)
	if err != nil {
		return nil, err
	}
	a := &Agent{cfg: cfg, keys: k, chainID: []byte(g.ChainID), l: l, log: log}
	var rpcs []string
	var sources []follow.Source
	var endpoints []gate.Endpoint
	for _, an := range cfg.Anchors {
		rpcs = append(rpcs, an.RPC)
		s, err := follow.NewRPC(an.RPC, time.Duration(cfg.Light.Timeout), cfg.Light.MaxAnswer)
		if err != nil {
			return nil, err
		}
		sources = append(sources, s)
		endpoints = append(endpoints, gate.NewHTTP(an.Fresh, time.Duration(cfg.Freshness.Timeout)))
	}
	lc := cfg.Light
	if a.light, err = follow.NewLight(follow.LightConfig{ChainID: g.ChainID, TrustHeight: lc.TrustHeight, TrustHash: cfg.TrustHash(),
		TrustPeriod: time.Duration(lc.TrustPeriod), ClockDrift: time.Duration(lc.ClockDrift), BlockLag: time.Duration(lc.BlockLag),
		Timeout: time.Duration(lc.Timeout), MaxAnswer: lc.MaxAnswer, Stall: time.Duration(lc.Stall), Dir: cfg.LightDir(), RPC: rpcs}); err != nil {
		return nil, err
	}
	var gt *gate.Gate
	now := func() time.Time {
		if gt == nil {
			return time.Now()
		}
		return gt.Now()
	}
	fp := fresh.Params{TTL: uint64(time.Duration(cfg.Freshness.TTL) / time.Second), Slack: uint64(time.Duration(cfg.Freshness.Slack) / time.Second)}
	if gt, err = gate.New(gate.Config{ChainID: a.chainID, Params: fp, Timeout: time.Duration(cfg.Freshness.Timeout), SavePath: cfg.Fresh()},
		endpoints, a.light.HeaderCheck(now), system{}, time.Now); err != nil {
		a.light.Close()
		return nil, err
	}
	if gt.Damaged() {
		log.Warn("the saved freshness round is damaged; starting stale")
	}
	start := time.Now()
	fc := cfg.Filter
	flt, err := filter.New(filter.Config{Capacity: fc.Capacity, PerPeer: fc.PerPeer, IdleTCP: time.Duration(fc.IdleTCP),
		IdleUDP: time.Duration(fc.IdleUDP), IdleICMP: time.Duration(fc.IdleICMP)}, func() int64 { return int64(time.Since(start)) })
	if err != nil {
		a.light.Close()
		return nil, err
	}
	tc := tunnel.Config{PrivateKey: k.WireGuard, ListenPort: cfg.Tunnel.ListenPort, Keepalive: uint16(time.Duration(cfg.Tunnel.Keepalive) / time.Second)}
	a.bind = reflex.NewBind(bind)
	if a.tun, err = tunnel.New(td, a.bind, tc, flt, &a.book, device.NewLogger(device.LogLevelError, "wireguard: ")); err != nil {
		a.light.Close()
		return nil, err
	}
	src, err := daemon.NewLedger(l, k.NodePublic().ID())
	if err != nil {
		a.close()
		return nil, err
	}
	a.src = src
	if a.reach, err = a.newReach(g, td); err != nil {
		a.close()
		return nil, err
	}
	lp := cfg.Loop
	if a.d, err = daemon.New(daemon.Config{Tick: time.Duration(lp.Tick), Sweep: time.Duration(lp.Sweep), Step: time.Duration(lp.Step)},
		src, follow.New(l, a.light, sources, now), gt, &addressed{Tunnel: a.tun, assign: assign}, flt, log); err != nil {
		a.close()
		return nil, err
	}
	if a.ctl, err = control.Listen(cfg.Control.Socket, a, a.allowed, callTimeout, cfg.Control.MaxClients, log); err != nil {
		a.close()
		return nil, err
	}
	return a, nil
}

func (a *Agent) newReach(g *genesis.Genesis, td tun.Device) (*reach.Worker, error) {
	ec := a.cfg.Endpoints
	adv, err := a.cfg.Advertised()
	if err != nil {
		return nil, err
	}
	if a.reflect, err = a.cfg.Reflectors(); err != nil {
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
	anchors := make([]reach.Anchor, len(a.cfg.Anchors))
	for i, an := range a.cfg.Anchors {
		anchors[i] = reach.NewHTTP(an.Fresh, ec.MaxAnswer)
	}
	for _, ad := range adv {
		if !policy.Usable(ad) {
			a.log.Warn("an advertised address is never published", "address", ad.String())
		}
	}
	return reach.New(reach.Config{ChainID: a.chainID, Key: &a.keys.Node, Timeout: time.Duration(ec.Timeout), MaxTargets: ec.MaxTargets, Switch: time.Duration(ec.Switch), Session: time.Duration(ec.Session), Anchors: anchors, Seq: seq,
		Book: &a.book, Set: a.tun.SetEndpoint, Log: a.log, Policy: policy}), nil
}

func (a *Agent) snapshot() (reach.Snapshot, bool, error) {
	c, _, err := a.src.Plan()
	if errors.Is(err, daemon.ErrNotEnrolled) || errors.Is(err, dataplane.ErrNotInForce) {
		return reach.Snapshot{}, false, nil
	}
	if err != nil {
		return reach.Snapshot{}, false, err
	}
	height, hash, err := a.light.Trusted()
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
	var snap reach.Snapshot
	var have bool
	ifcs := a.interfaces()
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
			local := reach.Local{Interfaces: ifcs, Reflexive: a.reflexive(ctx)}
			if err := a.reach.Round(ctx, &snap, &local); err != nil {
				a.log.Warn("endpoints", "err", err)
			}
		}
		for next := false; !next; {
			select {
			case <-ctx.Done():
				return
			case <-round.C:
				ifcs, next = a.interfaces(), true
			case <-check.C:
				if now, ok := a.interfacesNow(); ok && !slices.EqualFunc(now, ifcs, sameInterface) {
					ifcs, next = now, true
				} else if have {
					var err error
					if raw, err = a.tun.Stats(raw[:0]); err != nil {
						a.log.Warn("peer statistics", "err", err)
					}
					stats = convert(stats[:0], raw)
					a.reach.Rotate(&snap, stats)
				}
			}
		}
	}
}

func sameInterface(a, b reach.Interface) bool {
	return a.Name == b.Name && a.Up == b.Up && slices.Equal(a.Addrs, b.Addrs)
}

func convert(dst []reach.Stat, raw []tunnel.Stat) []reach.Stat {
	for i := range raw {
		dst = append(dst, reach.Stat{WireGuard: raw[i].WireGuard, Last: raw[i].Last, Tx: raw[i].Tx})
	}
	return dst
}

func (a *Agent) interfaces() []reach.Interface {
	ifcs, _ := a.interfacesNow()
	return ifcs
}

func (a *Agent) interfacesNow() ([]reach.Interface, bool) {
	if !a.cfg.Endpoints.Discover {
		return nil, true
	}
	ifcs, err := reach.Interfaces()
	if err != nil {
		a.log.Warn("interfaces", "err", err)
		return nil, false
	}
	return ifcs, true
}

func (a *Agent) reflexive(ctx context.Context) netip.AddrPort {
	if len(a.reflect) == 0 {
		return netip.AddrPort{}
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(a.cfg.Endpoints.Probe))
	defer cancel()
	got, err := a.bind.Probe(ctx, a.reflect)
	if err != nil {
		a.log.Debug("reflexive address", "err", err)
	}
	refl, sym := reflex.Classify(got)
	if a.sym.Swap(sym) != sym {
		a.log.Info("address mapping", "symmetric", sym)
	}
	return refl
}

func (a *Agent) allowed(uid uint32) bool {
	return uid == 0 || uid == uint32(os.Getuid()) || slices.Contains(a.cfg.Control.Allow, uid)
}

func (a *Agent) close() {
	if a.ctl != nil {
		a.ctl.Close()
	}
	a.tun.Close()
	a.light.Close()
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
	defer func() {
		cancel()
		<-done
	}()
	return a.d.Run(ctx)
}

func (a *Agent) Status() control.Status {
	st := a.d.Status()
	id, wg := a.keys.NodePublic().ID(), a.keys.WireGuardPublic()
	return control.Status{Node: hex.EncodeToString(id[:]), WireGuard: hex.EncodeToString(wg[:]), Height: st.Height, Fresh: st.Fresh,
		Up: st.Up, Peers: st.Peers, Symmetric: a.sym.Load()}
}

func (a *Agent) Sign(b []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout/2)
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

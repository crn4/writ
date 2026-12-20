package run

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"time"

	"github.com/crn4/writ/agent/chain"
	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/daemon"
	"github.com/crn4/writ/agent/keys"
	"github.com/crn4/writ/agent/member"
	"github.com/crn4/writ/agent/nodeplan"
	"github.com/crn4/writ/agent/reach"
	"github.com/crn4/writ/agent/reflex"
	"github.com/crn4/writ/agent/tunnel"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/delegation"
	"github.com/crn4/writ/follow"
	"github.com/crn4/writ/roster"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun"
)

var (
	ErrMemberKeys  = errors.New("agent: the delegation names other member keys")
	ErrMemberEnded = member.ErrEnded
)

type Member struct {
	plane
	chain    *chain.Chain
	fresh    func() bool
	tun      *tunnel.Tunnel
	bind     *reflex.Bind
	d        *daemon.Daemon[nodeplan.Plan]
	src      *member.Source
	worker   *member.Worker
	mstats   []tunnel.Stat
	addr     netip.Addr
	notAfter time.Time
	wall     func() time.Time
	tick     time.Duration
}

func OpenMember(ctx context.Context, cfg config.Config, k *keys.Keys, d *delegation.Delegation, td tun.Device, bind conn.Bind, log *slog.Logger, parent Parent) (*Member, error) {
	return openMember(ctx, cfg, k, d, td, bind, log, parent, nil)
}

func openMember(ctx context.Context, cfg config.Config, k *keys.Keys, d *delegation.Delegation, td tun.Device, bind conn.Bind, log *slog.Logger, parent Parent, wall func() time.Time) (*Member, error) {
	if d.Member.ID() != k.NodePublic().ID() || d.WireGuard != k.WireGuardPublic() {
		return nil, ErrMemberKeys
	}
	if err := d.Verify(); err != nil {
		return nil, err
	}
	if d.TrustHeight > 1<<62 {
		return nil, config.ErrInvalid
	}
	cfg.Light.TrustHeight, cfg.Light.TrustHash = int64(d.TrustHeight), hex.EncodeToString(d.TrustHash[:])
	if err := cfg.ValidateMember(); err != nil {
		return nil, err
	}
	ch, err := chain.Open(ctx, chain.Params{Genesis: cfg.Genesis, Dir: cfg.Dir, Anchors: cfg.Anchors, RelayPort: cfg.Endpoints.RelayPort, Light: cfg.Light, Freshness: cfg.Freshness, Wall: wall}, log)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(ch.ChainID, d.ChainID) {
		return nil, member.ErrChain
	}
	m := &Member{plane: plane{log: log, parent: parent}, chain: ch, fresh: ch.Gate.Fresh, notAfter: time.Unix(int64(min(d.NotAfter, 1<<62)), 0), wall: time.Now, tick: time.Duration(cfg.Loop.Tick),
		addr: netip.AddrFrom16(dataplane.MemberAddress(ch.Genesis.Params.NetworkPrefix, d.Pool.Bytes, d.Member.Bytes))}
	flt, err := newFilter(&cfg.Filter)
	if err != nil {
		return nil, err
	}
	mc := cfg.Member
	book := member.NewBook(member.Timing{Retry: time.Duration(mc.Retry), RetryMax: time.Duration(mc.RetryMax), Reintroduce: time.Duration(mc.Reintroduce),
		Stall: time.Duration(mc.Stall)}, rand.Reader)
	m.bind = memberBind(bind, cfg.Tunnel.MTU)
	tc := tunnel.Config{PrivateKey: k.WireGuard, ListenPort: cfg.Tunnel.ListenPort, Keepalive: uint16(time.Duration(cfg.Tunnel.Keepalive) / time.Second), Retry: time.Duration(cfg.Tunnel.Retry)}
	if m.tun, err = tunnel.New(td, m.bind, tc, flt, book, tunnel.ErrorLogger()); err != nil {
		return nil, err
	}
	if m.src, err = member.NewSource(ch.Ledger, d, ch.Gate.Now, book, uint32(time.Duration(cfg.DNS.TTL)/time.Second)); err != nil {
		m.close()
		return nil, err
	}
	inst := &addressed{Installer: m.tun}
	if parent != nil {
		inst.assign = parent.Address
	}
	if err := m.openNames(&cfg, ch.Genesis, inst); err != nil {
		m.close()
		return nil, err
	}
	lp := cfg.Loop
	if m.d, err = daemon.New(daemon.Config{Tick: time.Duration(lp.Tick), Sweep: time.Duration(lp.Sweep), Step: time.Duration(lp.Step)},
		m.src, ch, inst, flt, log); err != nil {
		m.close()
		return nil, err
	}
	policy := reach.Policy{Loopback: cfg.Endpoints.Loopback, Network: ch.Genesis.Params.NetworkPrefix}
	anchors := watchMembers(ch, func(as []member.Anchor) {
		if w := m.worker; w != nil {
			w.SetAnchors(as)
		}
	}, ch.HTTP, cfg.Endpoints.MaxAnswer)
	if m.worker, err = member.NewWorker(member.Config{
		Handshake: member.Handshake{ChainID: ch.ChainID, Delegation: d, Key: &k.Node, Net: m.bind, Rand: rand.Reader},
		Timing:    member.Timing{Retry: time.Duration(mc.Retry), RetryMax: time.Duration(mc.RetryMax), Reintroduce: time.Duration(mc.Reintroduce), Stall: time.Duration(mc.Stall)},
		Tick:      time.Duration(lp.Tick), Timeout: time.Duration(mc.Timeout), Directory: time.Duration(mc.Directory), LeaveTimeout: time.Duration(mc.Leave),
		Parallel: mc.Parallel, MaxTargets: cfg.Endpoints.MaxTargets, Usable: policy.Usable, Anchors: anchors, Now: ch.Gate.Now, Wall: time.Now,
		Snapshot: m.snapshot, Activity: m.activity, SetEndpoint: m.tun.SetEndpoint, Wake: m.d.Wake, Log: log}, book); err != nil {
		m.close()
		return nil, err
	}
	return m, nil
}

func watchMembers(src rosterSource, set func([]member.Anchor), client *http.Client, maxAnswer int64) []member.Anchor {
	src.SetOnRoster(func(r *roster.Roster) { set(memberAnchors(r, client, maxAnswer)) })
	return memberAnchors(src.Roster(), client, maxAnswer)
}

func memberAnchors(r *roster.Roster, client *http.Client, maxAnswer int64) []member.Anchor {
	out := make([]member.Anchor, len(r.Entries))
	for i := range r.Entries {
		out[i] = reach.NewHTTP(r.Entries[i].URL, client, maxAnswer)
	}
	return out
}

func (m *Member) snapshot(ctx context.Context) (member.Snapshot, bool, error) {
	var snap member.Snapshot
	var ok bool
	var err error
	if e := m.d.Do(ctx, func() {
		if snap.Fresh = m.d.Status().Fresh && m.fresh(); !snap.Fresh {
			return
		}
		if snap.Ended = m.src.Ended(); snap.Ended != nil {
			return
		}
		if snap.Targets, err = m.src.Targets(); err != nil {
			if errors.Is(err, dataplane.ErrNotInForce) {
				err = nil
			}
			return
		}
		if snap.Height, snap.Hash, err = m.chain.Trusted(); err == nil {
			ok = true
		}
	}); e != nil {
		return member.Snapshot{}, false, nil
	}
	return snap, ok, err
}

func (m *Member) activity(dst []member.Activity) []member.Activity {
	var err error
	if m.mstats, err = m.tun.Stats(m.mstats[:0]); err != nil {
		m.log.Warn("peer statistics", "err", err)
	}
	for i := range m.mstats {
		dst = append(dst, member.Activity{WireGuard: m.mstats[i].WireGuard, Last: m.mstats[i].Last})
	}
	return dst
}

func (m *Member) Address() netip.Addr { return m.addr }

func (m *Member) close() {
	if m.names != nil {
		m.names.Close()
	}
	if m.tun != nil {
		m.tun.Close()
	}
}

func (m *Member) Run(ctx context.Context) error {
	defer m.close()
	dctx, stop := context.WithCancel(context.Background())
	defer stop()
	done := make(chan error, 1)
	go func() { done <- m.d.Run(dctx) }()
	wctx, cancel := context.WithCancel(ctx)
	defer cancel()
	left := make(chan error, 1)
	go func() { left <- m.worker.Run(wctx) }()
	select {
	case err := <-left:
		stop()
		<-done
		return err
	case err := <-done:
		cancel()
		<-left
		if follow.Holds(err) {
			m.log.Error("the network runs rules this release does not implement; install a newer writ-agent", "err", err)
			return m.hold(ctx)
		}
		return err
	}
}

func (m *Member) hold(ctx context.Context) error {
	t := time.NewTicker(m.tick)
	defer t.Stop()
	for m.wall().Before(m.notAfter) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
	m.log.Info("the delegation expired")
	return nil
}

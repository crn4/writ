package relayd

import (
	"context"
	"crypto/rand"
	"log/slog"
	"net"
	"time"

	"github.com/crn4/writ/agent/chain"
	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/daemon"
	"github.com/crn4/writ/follow"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/gate"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/nodes"
)

type source struct {
	l    *ledger.Ledger
	last *nodes.Directory
	seen func(uint64)
}

func (s *source) Height() uint64 { return s.l.Height() }

func (s *source) Anchors() ([]fresh.Anchor, error) {
	if s.seen != nil {
		s.seen(s.l.Height())
	}
	return gate.Anchors(s.l.State())
}

func (s *source) Generation() uint64 { return s.l.Chain().Table().Generation() }
func (s *source) Plan() (*nodes.Directory, error) {
	s.last = nodes.Build(s.l.State(), s.l.Chain().Table(), s.last)
	return s.last, nil
}

type Relay struct {
	srv  *Server
	conn *net.UDPConn
	src  *source
	d    *daemon.Daemon[*nodes.Directory]
	log  *slog.Logger
}

func Open(ctx context.Context, cfg config.Relay, log *slog.Logger) (*Relay, error) {
	return open(ctx, cfg, log, nil)
}

func open(ctx context.Context, cfg config.Relay, log *slog.Logger, wall func() time.Time) (*Relay, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	ch, err := chain.Open(ctx, chain.Params{Genesis: cfg.Genesis, Dir: cfg.Dir, Anchors: cfg.Anchors, Light: cfg.Light, Freshness: cfg.Freshness, Wall: wall}, log)
	if err != nil {
		return nil, err
	}
	rc := cfg.Relay
	sc := Config{ChainID: ch.ChainID, Epoch: time.Duration(rc.Epoch), Session: time.Duration(rc.Session), MaxPacket: rc.MaxPacket,
		NodeRate: rc.NodeRate, NodeBytes: rc.NodeBytes, HelloRate: rc.HelloRate, RegisterRate: rc.RegisterRate,
		Buckets: rc.Buckets, SourceShare: rc.SourceShare, SourceFloor: rc.SourceFloor}
	if _, err := rand.Read(sc.Secret[:]); err != nil {
		return nil, err
	}
	r := &Relay{src: &source{l: ch.Ledger}, log: log}
	if r.srv, err = New(sc); err != nil {
		return nil, err
	}
	ua, err := net.ResolveUDPAddr("udp", rc.Listen)
	if err == nil {
		r.conn, err = net.ListenUDP("udp", ua)
	}
	if err != nil {
		return nil, err
	}
	lp := cfg.Loop
	if r.d, err = daemon.New(daemon.Config{Tick: time.Duration(lp.Tick), Sweep: time.Duration(lp.Sweep), Step: time.Duration(lp.Step)},
		daemon.Source[*nodes.Directory](r.src), ch, daemon.Tunnel[*nodes.Directory](r.srv), r.srv, log); err != nil {
		r.conn.Close()
		return nil, err
	}
	return r, nil
}

func (r *Relay) Addr() net.Addr { return r.conn.LocalAddr() }

func (r *Relay) Up() bool { return r.d.Status().Up }

func (r *Relay) Run(ctx context.Context) error {
	done := make(chan error, 1)
	go func() { done <- r.srv.Serve(r.conn) }()
	err := r.d.Run(ctx)
	r.conn.Close()
	<-done
	return r.ended(ctx, err)
}

func (r *Relay) ended(ctx context.Context, err error) error {
	if follow.Holds(err) {
		r.log.Error("the network runs rules this release does not implement; install a newer writ-relay", "err", err)
		<-ctx.Done()
		return ctx.Err()
	}
	return err
}

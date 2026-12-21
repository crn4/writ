package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/authz"
	"github.com/crn4/writ/bundle"
	"github.com/crn4/writ/cli/chain"
	"github.com/crn4/writ/cli/tint"
	"github.com/crn4/writ/endpoint"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/internal/osfile"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/optext"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/regenfile"
	"github.com/crn4/writ/state"
)

const (
	chainFile = "chain.json"
	headFile  = "head"
)

const dailyHint = "  the daily limit passes at 00:00 UTC; the drafts stay queued"

var (
	errAnchorSetChain = errors.New("an AnchorSet on a chain goes through writ anchor add and writ anchor remove, which check the new anchor and the live anchors first; drop the draft")
	ErrUnreachable    = errors.New("chain not reachable")
	errNoFollower     = errors.New("this build of writ cannot follow a chain")
	ErrBootRefused    = errors.New("chain init: refused to start from the anchors' chain")
	ErrBootBusy       = errors.New("chain init: no anchor gave a snapshot now; run it again later")
	ErrBootFailed     = errors.New("chain init: not started from a snapshot, nothing is written")
	ErrBootNoSnapshot = errors.New("chain init: no anchor that answered has a snapshot below the trusted block that this home takes")
	errBootSource     = errors.New("chain init: a server of -rpc asked during the start is not an anchor of the chain at the trusted block")
)

type Head struct {
	Height uint64
	Hash   [32]byte
	Time   uint64
}

type Link struct {
	Head        string
	RPC         []string
	TrustHeight uint64
	TrustHash   [32]byte
	TrustPeriod time.Duration
	Timeout     time.Duration
	Poll        time.Duration
	MaxAnswer   int64
	MaxSnapshot uint64
	SnapshotFor time.Duration
	TLS         *tls.Config
	Keys        func(*state.State) error
}

type Follower interface {
	Root(ctx context.Context, l *ledger.Ledger, k *Link) (Head, error)
	Follow(ctx context.Context, l *ledger.Ledger, k *Link, need uint64) (Head, error)
	Boot(ctx context.Context, dir string, g *genesis.Genesis, k *Link) (uint64, error)
}

type chainConfig struct {
	RPC                []string      `json:"rpc"`
	TrustHeight        uint64        `json:"trust_height,omitempty"`
	TrustHash          string        `json:"trust_hash,omitempty"`
	TrustPeriodSeconds int64         `json:"trust_period_seconds"`
	TimeoutSeconds     int64         `json:"timeout_seconds"`
	MaxLagSeconds      int64         `json:"max_lag_seconds"`
	PollMS             int64         `json:"poll_ms"`
	AnchorTimeoutMS    int64         `json:"anchor_timeout_ms"`
	MaxAnswerBytes     int64         `json:"max_answer_bytes"`
	AnchorKeys         []genesis.Key `json:"anchor_keys,omitempty"`
	Entry              *entryConfig  `json:"entry,omitempty"`
}

type entryConfig struct {
	Anchors  []bundle.Anchor `json:"anchors,omitempty"`
	URL      string          `json:"url,omitempty"`
	Server   genesis.Key     `json:"server"`
	Endpoint string          `json:"endpoint"`
	Relay    string          `json:"relay,omitempty"`
}

func (n *entryConfig) anchors() []bundle.Anchor {
	if len(n.Anchors) == 0 && n.URL != "" {
		return []bundle.Anchor{{URL: n.URL, Relay: n.Relay}}
	}
	return n.Anchors
}

func defaultChainConfig(rpc []string) chainConfig {
	return chainConfig{RPC: rpc, TrustPeriodSeconds: 30 * 24 * 3600, TimeoutSeconds: 30, MaxLagSeconds: 120, PollMS: 200, AnchorTimeoutMS: 5000, MaxAnswerBytes: 64 << 20}
}

func (e *Env) chainMode() bool {
	_, err := os.Stat(filepath.Join(e.Config.Chain(), chainFile))
	return err == nil
}

func parseRPC(s string) ([]string, error) {
	rpc := split(s)
	for i, u := range rpc {
		u = strings.TrimSuffix(u, "/")
		rpc[i] = u
		if !bundle.ValidURL(u) || strings.HasSuffix(u, "/") || slices.Contains(rpc[:i], u) {
			return nil, chain.ErrURL
		}
	}
	if len(rpc) < 1 {
		return nil, fmt.Errorf("at least one anchor: %w", ErrValue)
	}
	return rpc, nil
}

func parseTrust(s string) (uint64, [32]byte, error) {
	var hash [32]byte
	hs, xs, ok := strings.Cut(s, ":")
	h, err := strconv.ParseUint(hs, 10, 63)
	raw, herr := hex.DecodeString(xs)
	if !ok || err != nil || h == 0 || herr != nil || len(raw) != len(hash) {
		return 0, hash, fmt.Errorf("trust %q: want HEIGHT:HASH, the hash of 64 hex digits: %w", s, ErrValue)
	}
	copy(hash[:], raw)
	return h, hash, nil
}

func (c *chainConfig) trust() (uint64, [32]byte, error) {
	if c.TrustHeight == 0 {
		return 0, [32]byte{}, nil
	}
	return parseTrust(fmt.Sprintf("%d:%s", c.TrustHeight, c.TrustHash))
}

func (e *Env) chainConfig() (chainConfig, error) {
	c := defaultChainConfig(nil)
	b, err := os.ReadFile(filepath.Join(e.Config.Chain(), chainFile))
	if err != nil {
		return c, err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil {
		return c, err
	}
	if _, err := d.Token(); err != io.EOF || c.TrustPeriodSeconds < 1 || c.TrustPeriodSeconds > int64(authz.AnchorTenure) || c.TimeoutSeconds < 2 || c.MaxLagSeconds < 1 || c.PollMS < 1 || c.AnchorTimeoutMS < 1 ||
		c.MaxAnswerBytes < 1 || (c.TrustHeight == 0) != (c.TrustHash == "") {
		return c, ErrValue
	}
	if c.RPC, err = parseRPC(strings.Join(c.RPC, ",")); err != nil {
		return c, err
	}
	if _, _, err := c.trust(); err != nil {
		return c, err
	}
	if c.Entry != nil {
		if err := c.Entry.valid(); err != nil {
			return c, err
		}
	}
	return c, nil
}

func (n *entryConfig) valid() error {
	if len(n.Anchors) > 0 && (n.URL != "" || n.Relay != "") {
		return fmt.Errorf("chain.json entry: both anchors and url: %w", ErrValue)
	}
	as := n.anchors()
	if len(as) == 0 {
		return fmt.Errorf("chain.json entry: no anchors: %w", ErrValue)
	}
	for _, a := range as {
		if !bundle.ValidURL(a.URL) || strings.HasSuffix(a.URL, "/") {
			return fmt.Errorf("chain.json entry url %q: %w", a.URL, ErrValue)
		}
		if a.Relay != "" {
			if r, err := netip.ParseAddrPort(a.Relay); err != nil || !endpoint.Valid(r) {
				return fmt.Errorf("chain.json entry relay %q: %w", a.Relay, ErrValue)
			}
		}
	}
	if _, err := n.Server.PubKey(); err != nil {
		return fmt.Errorf("chain.json entry server: %w", ErrValue)
	}
	if ep, err := netip.ParseAddrPort(n.Endpoint); err != nil || !endpoint.Valid(ep) {
		return fmt.Errorf("chain.json entry endpoint %q: %w", n.Endpoint, ErrValue)
	}
	return nil
}

type keySnapshot struct {
	set []fresh.Anchor
	err error
}

type tlsKeys struct {
	pinned []fresh.Anchor
	cur    atomic.Pointer[keySnapshot]
}

func (k *tlsKeys) take(s *state.State) error {
	set, err := anchortls.Anchors(s)
	if err != nil {
		k.cur.Store(&keySnapshot{err: err})
		return err
	}
	k.cur.Store(&keySnapshot{set: anchortls.With(set, k.pinned)})
	return nil
}

func (k *tlsKeys) get() ([]fresh.Anchor, error) {
	s := k.cur.Load()
	return s.set, s.err
}

func (e *Env) anchorTLS(l *ledger.Ledger, c *chainConfig) (*tls.Config, *tlsKeys, error) {
	pinned, err := anchortls.Pinned(c.AnchorKeys)
	if err != nil {
		return nil, nil, err
	}
	k := &tlsKeys{pinned: pinned}
	if err := k.take(l.State()); err != nil {
		return nil, nil, err
	}
	return anchortls.Client([]byte(l.State().ChainID()), k.get, time.Now), k, nil
}

func (e *Env) clients(l *ledger.Ledger, c *chainConfig) ([]*chain.Client, error) {
	tc, _, err := e.anchorTLS(l, c)
	if err != nil {
		return nil, err
	}
	var out []*chain.Client
	for _, u := range rosterURLs(l.State(), c.RPC) {
		cl, err := chain.New(u, time.Duration(c.TimeoutSeconds)*time.Second, c.MaxAnswerBytes, tc)
		if err != nil {
			return nil, err
		}
		out = append(out, cl)
	}
	return out, nil
}

func (e *Env) sync(l *ledger.Ledger, need uint64) (Head, error) {
	if e.Chain == nil {
		return Head{}, errNoFollower
	}
	c, err := e.chainConfig()
	if err != nil {
		return Head{}, err
	}
	tc, keys, err := e.anchorTLS(l, &c)
	if err != nil {
		return Head{}, err
	}
	k := &Link{Head: filepath.Join(e.Config.Chain(), headFile), RPC: c.RPC, TrustPeriod: time.Duration(c.TrustPeriodSeconds) * time.Second,
		Timeout: time.Duration(c.TimeoutSeconds) * time.Second, Poll: time.Duration(c.PollMS) * time.Millisecond, MaxAnswer: c.MaxAnswerBytes, TLS: tc, Keys: keys.take}
	if k.TrustHeight, k.TrustHash, err = c.trust(); err != nil {
		return Head{}, err
	}
	ctx := context.Background()
	derived := k.TrustHeight == 0
	if derived {
		h, err := e.Chain.Root(ctx, l, k)
		if err != nil {
			return Head{}, err
		}
		k.TrustHeight, k.TrustHash = h.Height, h.Hash
	}
	head, err := e.Chain.Follow(ctx, l, k, need)
	if err != nil || !derived {
		return head, err
	}
	c.TrustHeight, c.TrustHash = k.TrustHeight, hex.EncodeToString(k.TrustHash[:])
	if err := writeChainConfig(filepath.Join(e.Config.Chain(), chainFile), &c); err != nil {
		return Head{}, err
	}
	fmt.Fprintf(e.Out, "trusting block %d (%x), signed by the anchors of this home's state\n", k.TrustHeight, k.TrustHash)
	return head, nil
}

func (e *Env) current(l *ledger.Ledger) error {
	if !e.chainMode() {
		return nil
	}
	c, err := e.chainConfig()
	if err != nil {
		return err
	}
	pulse := e.Pulse
	if pulse == nil {
		pulse = func(l *ledger.Ledger) (uint64, error) { return e.pulseNow(l, &c) }
	}
	now, err := pulse(l)
	if err != nil {
		return err
	}
	e.chainNow = now
	return nil
}

func (e *Env) chain(args []string) error {
	if len(args) == 0 {
		return ErrUsage
	}
	switch args[0] {
	case "init":
		return e.chainInit(args[1:])
	case "genesis":
		return e.chainGenesis(args[1:])
	case "sync":
		l, head, err := e.ledgerAt()
		if err != nil {
			return err
		}
		fmt.Fprintf(e.Out, "height %d, time %s\n", l.Height(), optext.Stamp(l.Time()))
		if head.Height > 0 {
			fmt.Fprintf(e.Out, "verified head %d:%x\n", head.Height, head.Hash)
		}
		if c := l.State().Control(); c.Pending(l.Time()) {
			fmt.Fprintf(e.Out, "rules %d, rules %d from %s\n", c.Version(l.Time()), c.Next, optext.Stamp(c.At))
		} else if v := c.Version(l.Time()); v > 0 {
			fmt.Fprintf(e.Out, "rules %d\n", v)
		}
		return nil
	case "trust":
		return e.chainTrust(args[1:])
	case "submit":
		return e.submit()
	case "show":
		return e.show()
	case "regenesis":
		return e.chainRegenesis(args[1:])
	case "bundle":
		return e.chainBundle(args[1:])
	}
	return ErrUsage
}

func writeChainConfig(path string, c *chainConfig) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return osfile.WriteAtomic(path, append(b, '\n'), 0o600)
}

func writeExclusive(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func writeReplace(path string, b []byte) error {
	return osfile.WriteAtomic(path, b, 0o644)
}

func (e *Env) chainGenesis(args []string) error {
	fs := newFlags("chain genesis")
	id := fs.String("chain", "writ", "chain id")
	roots := fs.String("root", "", "root key names")
	threshold := fs.Uint("threshold", 1, "root threshold")
	at := fs.Uint64("time", 0, "genesis time, unix (default now)")
	out := fs.String("out", "", "file to write")
	name := fs.String("name", "", "the network's DNS label")
	anchors := fs.String("anchors", "", "the anchors VALIDATOR:FRESHNESS@IP:PORT/P2P-PORT/NODE-ID,... from writ-anchor keys, with their endpoints under -rules 1 or later and without under -rules 0 (default none, for writ-anchor testnet)")
	rules := fs.Uint64("rules", 0, "the rules version the chain starts with: under 1 and later every anchor carries its endpoint")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *out == "" || *threshold > 255 {
		return ErrValue
	}
	if known := e.rules(); *rules > known {
		return fmt.Errorf("chain genesis: -rules %d: this release knows rules up to %d: %w", *rules, known, ErrValue)
	}
	g := genesis.Genesis{ChainID: *id, Time: *at, AppVersion: *rules, Params: params.Default(), Threshold: uint8(*threshold)}
	label, err := params.NewLabel([]byte(*name))
	if err != nil {
		return fmt.Errorf("chain genesis: -name %q: %w", *name, ErrValue)
	}
	g.Params.NetworkName = label
	ula, err := params.RandomULA(e.Rand)
	if err != nil {
		return err
	}
	g.Params.NetworkPrefix = ula
	if g.Time == 0 {
		g.Time = e.Now()
	}
	for _, name := range split(*roots) {
		p, err := e.public(name)
		if err != nil {
			return err
		}
		g.RootKeys = append(g.RootKeys, genesis.KeyOf(p))
	}
	if len(g.RootKeys) == 0 || !state.RootThreshold(g.Threshold, len(g.RootKeys)) {
		return fmt.Errorf("chain genesis: the threshold must be above half of the root keys: %w", ErrValue)
	}
	with := "without anchors"
	if *anchors == "" && *rules >= 1 {
		return fmt.Errorf("chain genesis: -rules %d names every anchor with its endpoint; give -anchors (a genesis without anchors, for writ-anchor testnet, is at rules 0): %w", *rules, ErrValue)
	}
	if *anchors != "" {
		as, err := anchorList(*anchors)
		if err != nil {
			return err
		}
		for _, a := range as {
			if a.HasEndpoint != (*rules >= 1) {
				return fmt.Errorf("chain genesis: under -rules 1 or later every anchor carries its endpoint (@IP:PORT/P2P-PORT/NODE-ID), under -rules 0 none: %w", ErrValue)
			}
			g.Anchors = append(g.Anchors, genesis.AnchorOf(a))
		}
		if _, err := g.State(); err != nil {
			return fmt.Errorf("chain genesis: %w", err)
		}
		with = fmt.Sprintf("with %d anchors", len(g.Anchors))
	}
	b, err := genesis.Marshal(&g)
	if err != nil {
		return err
	}
	if err := writeExclusive(*out, b); err != nil {
		return err
	}
	fmt.Fprintf(e.Out, "genesis of %s at %s, rules %d, %s, in %s\n", g.ChainID, optext.Stamp(g.Time), g.AppVersion, with, *out)
	return nil
}

func (e *Env) chainInit(args []string) error {
	fs := newFlags("chain init")
	file := fs.String("genesis", "", "genesis.json of an anchor")
	rpcs := fs.String("rpc", "", "addresses of the TLS services of the anchors: those without an address in the state (the anchors of a genesis at rules 0), more than a third of the set at least; any of them, as the first contact, when every anchor has one (a genesis at rules 1 or later); the current anchors when setting up an aged home")
	trusted := fs.String("trust", "", "trusted block HEIGHT:HASH, as writ chain sync of another home prints it; above 1 the home starts from a snapshot below it (default: the next block, checked against the genesis)")
	snapMax := fs.Uint64("snapshot-max", 64<<20, "with -trust: the largest snapshot to download, in bytes")
	snapFor := fs.Duration("snapshot-timeout", 10*time.Minute, "with -trust: the limit for taking the snapshot and the blocks up to the trusted block")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if _, err := os.Stat(e.Config.Dev()); err == nil {
		return errors.New("chain init: a dev chain exists in this home")
	}
	rpc, err := parseRPC(*rpcs)
	if err != nil {
		return err
	}
	cfg := defaultChainConfig(rpc)
	if *trusted != "" {
		h, hash, err := parseTrust(*trusted)
		if err != nil {
			return err
		}
		cfg.TrustHeight, cfg.TrustHash = h, hex.EncodeToString(hash[:])
	}
	if _, err := os.Stat(e.Config.Chain()); err == nil {
		return errors.New("chain init: a chain exists in this home")
	}
	b, err := os.ReadFile(*file)
	if err != nil {
		return err
	}
	chainID, appState, err := chain.AppState(b)
	if err != nil {
		return err
	}
	if rg, ok := regenfile.ParseGenesis(appState); ok {
		r, s, _, err := rg.Open()
		if err != nil {
			return err
		}
		if string(r.ChainID) != chainID {
			return genesis.ErrInvalid
		}
		if cfg.TrustHeight != 0 && cfg.TrustHeight <= r.Height {
			return fmt.Errorf("chain init: the trusted block must be above H = %d of the Regenesis: %w", r.Height, ErrValue)
		}
		if err := initBase(e.Config.Chain(), s, r, &cfg); err != nil {
			os.RemoveAll(e.Config.Chain())
			return err
		}
		fmt.Fprintf(e.Out, "chain %s from block %d via %s\n", chainID, r.Height, strings.Join(rpc, ", "))
		return nil
	}
	g, err := genesis.Parse(appState)
	if err != nil {
		return err
	}
	if g.ChainID != chainID {
		return genesis.ErrInvalid
	}
	if *snapMax == 0 || *snapFor <= 0 {
		return fmt.Errorf("chain init: -snapshot-max and -snapshot-timeout must be positive: %w", ErrValue)
	}
	from, err := e.bootChain(&g, &cfg, *snapMax, *snapFor)
	if err != nil {
		return err
	}
	if from == 0 {
		if err := ledger.Init(e.Config.Chain(), &g); err != nil {
			os.RemoveAll(e.Config.Chain())
			return err
		}
	}
	if err := writeChainConfig(filepath.Join(e.Config.Chain(), chainFile), &cfg); err != nil {
		os.RemoveAll(e.Config.Chain())
		return err
	}
	if from > 0 {
		fmt.Fprintf(e.Out, "chain %s via %s, from the snapshot at block %d\n", chainID, strings.Join(rpc, ", "), from)
		return nil
	}
	fmt.Fprintf(e.Out, "chain %s via %s\n", chainID, strings.Join(rpc, ", "))
	return nil
}

func (e *Env) bootChain(g *genesis.Genesis, c *chainConfig, snapMax uint64, snapFor time.Duration) (uint64, error) {
	if e.Chain == nil || c.TrustHeight < 2 {
		return 0, nil
	}
	late := anchortls.NewLate([]byte(g.ChainID), time.Now)
	k := &Link{RPC: c.RPC, TrustPeriod: time.Duration(c.TrustPeriodSeconds) * time.Second, Timeout: time.Duration(c.TimeoutSeconds) * time.Second,
		MaxAnswer: c.MaxAnswerBytes, MaxSnapshot: snapMax, SnapshotFor: snapFor, TLS: late.Config()}
	var err error
	if k.TrustHeight, k.TrustHash, err = c.trust(); err != nil {
		return 0, err
	}
	fmt.Fprintf(e.Out, "taking a snapshot below block %d from the anchors\n", c.TrustHeight)
	h, err := e.Chain.Boot(context.Background(), e.Config.Chain(), g, k)
	switch {
	case errors.Is(err, ErrBootRefused):
		return 0, err
	case errors.Is(err, ErrBootBusy):
		return 0, err
	case errors.Is(err, ErrBootFailed):
		return 0, err
	case errors.Is(err, ErrBootNoSnapshot):
		fmt.Fprintf(e.Out, "%s: %v; replaying from the genesis\n", e.Paint.Paint(tint.Warn, "no snapshot taken"), err)
		return 0, nil
	case err != nil:
		return 0, err
	}
	v, err := e.verifier()
	var l *ledger.Ledger
	if err == nil {
		l, err = ledger.Open(e.Config.Chain(), v)
	}
	if err == nil {
		var keys []fresh.Anchor
		at := l.State()
		if keys, err = anchortls.Anchors(at); err == nil {
			if err = late.Settle(keys); err != nil {
				err = fmt.Errorf("%w (one of %s): %w", errBootSource, strings.Join(c.RPC, ", "), err)
			}
		}
	}
	if err != nil {
		return 0, errors.Join(err, os.RemoveAll(e.Config.Chain()))
	}
	return h, nil
}

func (e *Env) chainTrust(args []string) error {
	if len(args) != 1 {
		return ErrUsage
	}
	if !e.chainMode() {
		return errors.New("chain trust: no chain; run writ chain init")
	}
	h, hash, err := parseTrust(args[0])
	if err != nil {
		return err
	}
	c, err := e.chainConfig()
	if err != nil {
		return err
	}
	v, err := e.verifier()
	if err != nil {
		return err
	}
	l, err := ledger.OpenTrackedFor(e.Config.Chain(), v, e.rules())
	if err != nil {
		return err
	}
	if h <= l.Height() {
		return fmt.Errorf("chain trust: the home is at block %d; a trusted block must be above it (or remove chain/ and run writ chain init): %w", l.Height(), ErrValue)
	}
	c.TrustHeight, c.TrustHash = h, hex.EncodeToString(hash[:])
	if err := writeChainConfig(filepath.Join(e.Config.Chain(), chainFile), &c); err != nil {
		return err
	}
	fmt.Fprintf(e.Out, "trusting block %d (%x)\n", h, hash)
	return nil
}

func (e *Env) submit() error {
	if !e.chainMode() {
		return errors.New("chain submit: no chain; run writ chain init")
	}
	l, err := e.ledger()
	if err != nil {
		return err
	}
	cfg, err := e.chainConfig()
	if err != nil {
		return err
	}
	if err := e.current(l); err != nil {
		return err
	}
	clients, err := e.clients(l, &cfg)
	if err != nil {
		return err
	}
	q := e.queue()
	ps, err := e.collect(l, q, false, true)
	if err != nil {
		return err
	}
	slices.SortStableFunc(ps, func(a, b pending) int {
		ra, rb := a.d.Op.Kind.IsRevoke(), b.d.Op.Kind.IsRevoke()
		switch {
		case ra && !rb:
			return -1
		case rb && !ra:
			return 1
		}
		return 0
	})
	_, threshold := l.State().Root()
	var pick [1]byte
	if _, err := io.ReadFull(e.Rand, pick[:]); err != nil {
		return err
	}
	clients = append(clients[int(pick[0])%len(clients):], clients[:int(pick[0])%len(clients)]...)
	failed := map[op.KeyID]string{}
	var unknown string
	var sent []pending
	var last int64
	var sendErr error
	var held string
	checked := false
	for _, p := range ps {
		author := p.d.Op.Author
		ref := e.nameOf(author) + ":" + p.name
		if !p.d.Op.Kind.IsRevoke() && !checked {
			checked = true
			if held, err = e.revokesHeld(l, sent, last); err != nil {
				return err
			}
		}
		if held != "" && !p.d.Op.Kind.IsRevoke() {
			fmt.Fprintf(e.Out, "  %s %s: it waits for %s\n", ref, e.Paint.Paint(tint.Bad, "not sent"), held)
			continue
		}
		if first, ok := failed[author]; ok && !p.d.Op.Kind.IsRevoke() {
			fmt.Fprintf(e.Out, "  %s %s: %s was rejected\n", ref, e.Paint.Paint(tint.Bad, "not sent"), first)
			continue
		}
		if unknown != "" && !p.d.Op.Kind.IsRevoke() {
			fmt.Fprintf(e.Out, "  %s %s: the outcome of %s is not known yet\n", ref, e.Paint.Paint(tint.Bad, "not sent"), unknown)
			continue
		}
		if p.d.Op.Kind == op.KindAnchorSet {
			fmt.Fprintf(e.Out, "  %s %s: %s\n", ref, e.Paint.Paint(tint.Bad, "not sent"), errAnchorSetChain)
			failed[author] = ref
			continue
		}
		if p.d.Op.Kind == op.KindUpgrade {
			err := fmt.Errorf("upgrade: T is less than a day ahead; draft a new Upgrade: %w", ErrValue)
			if p.d.Op.Body.Upgrade.At >= e.Now()+upgradeMinLead {
				err = e.anchorsImplement(l, p.d.Op.Body.Upgrade.Version)
			}
			if err != nil {
				fmt.Fprintf(e.Out, "  %s %s: %s\n", ref, e.Paint.Paint(tint.Bad, "not sent"), printable(err.Error()))
				failed[author] = ref
				continue
			}
		}
		tx, err := p.d.AppendEnvelope(nil, int(threshold))
		if err != nil {
			return err
		}
		if err := oversized(len(tx), p.d.Op.Kind); err != nil {
			fmt.Fprintf(e.Out, "  %s %s: %s\n", ref, e.Paint.Paint(tint.Bad, "not sent"), printable(err.Error()))
			failed[author] = ref
			continue
		}
		res, err := commit(clients, tx)
		if errors.Is(err, chain.ErrRPC) {
			fmt.Fprintf(e.Out, "  %s: an anchor answered with an error (%s); checking the chain\n", ref, printable(answered(err)))
			sent = append(sent, p)
			if unknown == "" && !p.d.Op.Kind.IsRevoke() {
				unknown = ref
			}
			continue
		}
		if err != nil {
			sendErr = fmt.Errorf("%s: %w: %w", ref, ErrUnreachable, err)
			break
		}
		sent = append(sent, p)
		if !res.OK {
			reason := res.CheckLog
			if reason == "" {
				reason = res.Log
			}
			fmt.Fprintf(e.Out, "  %s %s: %s\n", ref, e.Paint.Paint(tint.Bad, "rejected"), printable(reason))
			if strings.Contains(reason, fold.ErrDaily.Error()) {
				e.dailyBudget(l, &p.d.Op)
				fmt.Fprintln(e.Out, dailyHint)
			}
			if !p.d.Op.Kind.IsRevoke() {
				failed[author] = ref
			}
			continue
		}
		fmt.Fprintf(e.Out, "  %s committed in block %d, by the anchor's answer\n", ref, res.Height)
		last = max(last, res.Height)
	}
	if len(sent) == 0 {
		return sendErr
	}
	_, err = e.sync(l, uint64(last))
	if err != nil && !errors.Is(err, ErrUnreachable) {
		return err
	}
	for _, p := range sent {
		ref := e.nameOf(p.d.Op.Author) + ":" + p.name
		at, ok := e.applied(l, &p.d.Op)
		switch {
		case !ok:
			fmt.Fprintf(e.Out, "  %s is not in the verified chain up to block %d; it stays queued\n", ref, l.Height())
			continue
		case at > 0:
			fmt.Fprintf(e.Out, "  %s %s in block %d\n", ref, e.Paint.Paint(tint.Good, "applied"), at)
		default:
			if why, _ := revokeDone(l.State(), &p.d.Op, l.Time()); why == expiredEra {
				fmt.Fprintf(e.Out, "  %s %s\n", ref, why)
			} else {
				fmt.Fprintf(e.Out, "  %s %s\n", ref, e.Paint.Paint(tint.Good, "applied"))
			}
		}
		if err := q.Done(p.d.Op.Author, p.name); err != nil {
			return err
		}
	}
	return errors.Join(sendErr, err)
}

func commit(clients []*chain.Client, tx []byte) (chain.Result, error) {
	var errs []error
	for i, c := range clients {
		done := make(chan struct{})
		go spread(clients, i, tx, done)
		res, err := c.Commit(context.Background(), tx)
		close(done)
		if err == nil {
			return res, nil
		}
		errs = append(errs, err)
	}
	return chain.Result{}, errors.Join(errs...)
}

const spreadDelay = 200 * time.Millisecond

func spread(clients []*chain.Client, first int, tx []byte, done <-chan struct{}) {
	select {
	case <-done:
		return
	case <-time.After(spreadDelay):
	}
	for j, c := range clients {
		if j != first {
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), c.Timeout())
				defer cancel()
				c.Send(ctx, tx)
			}()
		}
	}
}

func (e *Env) revokesHeld(l *ledger.Ledger, sent []pending, last int64) (string, error) {
	if len(sent) == 0 {
		return "", nil
	}
	if _, err := e.sync(l, uint64(last)); err != nil && !errors.Is(err, ErrUnreachable) {
		return "", err
	}
	for _, p := range sent {
		if revoked(l.State(), &p.d.Op, l.Time()) {
			continue
		}
		ref := e.nameOf(p.d.Op.Author) + ":" + p.name
		if p.d.Op.NotAfter <= l.Time() {
			return fmt.Sprintf("%s, which has expired (its NotAfter has passed): draft the Revoke again, then drop this one with writ queue drop %s", ref, ref), nil
		}
		return fmt.Sprintf("%s, which is not in the verified chain yet (if the chain refuses it for good, drop it with writ queue drop %s and draft it again if its target is still in force)", ref, ref), nil
	}
	return "", nil
}

func (e *Env) applied(l *ledger.Ledger, o *op.Op) (uint64, bool) {
	if o.Kind.IsRevoke() {
		return 0, revoked(l.State(), o, l.Time())
	}
	in, ok := l.Included(o.Author, o.Counter)
	return in.Height, ok && in.ID == opID(o)
}

func revoked(s *state.State, o *op.Op, head uint64) bool {
	_, ok := revokeDone(s, o, head)
	return ok
}

const expiredEra = "revokes an era that has expired; there is nothing left to revoke"

func revokeDone(s *state.State, o *op.Op, head uint64) (string, bool) {
	switch o.Kind {
	case op.KindRevokeEra:
		x, ok := s.EraByRef(o.Body.RevokeEra.Era)
		switch {
		case ok && s.Era(x).ClosedAt != 0:
			return "is already applied on the chain", true
		case ok && !s.OwnAlive(x, head):
			return expiredEra, true
		}
	case op.KindRevokeSubject:
		k, ok := s.KeyByID(o.Body.RevokeSubject.Subject)
		if ok && s.Key(k).RevokedAt != 0 {
			return "is already applied on the chain", true
		}
	}
	return "", false
}

func answered(err error) string {
	if j, ok := err.(interface{ Unwrap() []error }); ok {
		for _, e := range j.Unwrap() {
			if errors.Is(e, chain.ErrRPC) {
				return e.Error()
			}
		}
	}
	return err.Error()
}

func opID(o *op.Op) [32]byte {
	return sha256.Sum256(op.AppendSigned(nil, o))
}

func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return '?'
	}, s)
}

func (e *Env) anchorsImplement(l *ledger.Ledger, version uint64) error {
	if e.Chain == nil {
		return errNoFollower
	}
	c, err := e.chainConfig()
	if err != nil {
		return err
	}
	set, err := anchortls.Anchors(l.State())
	if err != nil {
		return err
	}
	chainID := []byte(l.State().ChainID())
	ready := make(map[op.KeyID]bool, len(set))
	var problems []error
	for _, u := range rosterURLs(l.State(), c.RPC) {
		var bound op.KeyID
		tc := anchortls.WithBound(anchortls.Client(chainID, func() ([]fresh.Anchor, error) { return set, nil }, time.Now), func(k op.KeyID) { bound = k })
		cl, err := chain.New(u, time.Duration(c.TimeoutSeconds)*time.Second, c.MaxAnswerBytes, tc)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), cl.Timeout())
		v, err := cl.Rules(ctx)
		cancel()
		switch {
		case err != nil:
			problems = append(problems, fmt.Errorf("%s does not report its rules (abci_info in its rpc_methods?): %w", u, err))
		case v < version:
			problems = append(problems, fmt.Errorf("%s implements rules up to %d", u, v))
		default:
			ready[bound] = true
		}
	}
	for _, a := range set {
		if !ready[a.ID] {
			return fmt.Errorf("upgrade: anchor %x has not reported a release implementing rules %d; list every anchor without an address in the state in rpc of chain.json and update it first: %w", a.ID[:8], version, errors.Join(append(problems, ErrValue)...))
		}
	}
	return nil
}

func oversized(n int, kind op.Kind) error {
	if n <= params.MaxOpBytes {
		return nil
	}
	split := ""
	if kind == op.KindGrant {
		split = "; split the caps into several Grants"
	}
	return fmt.Errorf("the operation would be %d bytes, over the %d the anchors take%s: %w", n, params.MaxOpBytes, split, ErrValue)
}

func (e *Env) dailyBudget(l *ledger.Ledger, o *op.Op) {
	s := l.State()
	v := s.Version(e.chainTime(l))
	if v < 2 || !o.HasEra {
		return
	}
	era, ok := s.EraByRef(o.Era)
	if !ok {
		return
	}
	daily, limit := s.Params().DailyOps, s.Era(era).NodeLimit
	fmt.Fprintf(e.Out, "  by era %s this key makes at most %d operations a day: %d, and %d for the era's node limit of %d\n",
		e.refString(o.Era.Author, o.Era.Counter), fold.DailyBudget(v, daily, limit), daily, fold.DailyBudget(v, daily, limit)-uint64(daily), limit)
}

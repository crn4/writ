package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/chain"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/regen"
)

const chainFile = "chain.json"

type chainConfig struct {
	RPC            string        `json:"rpc"`
	TimeoutSeconds int64         `json:"timeout_seconds"`
	MaxLagSeconds  int64         `json:"max_lag_seconds"`
	PollMS         int64         `json:"poll_ms"`
	MaxAnswerBytes int64         `json:"max_answer_bytes"`
	AnchorKeys     []genesis.Key `json:"anchor_keys,omitempty"`
}

var errUnreachable = errors.New("chain not reachable")

func defaultChainConfig(rpc string) chainConfig {
	return chainConfig{RPC: rpc, TimeoutSeconds: 30, MaxLagSeconds: 120, PollMS: 200, MaxAnswerBytes: 64 << 20}
}

func (e *Env) chainMode() bool {
	_, err := os.Stat(filepath.Join(e.Config.Chain(), chainFile))
	return err == nil
}

func (e *Env) chainConfig() (chainConfig, error) {
	c := defaultChainConfig("")
	b, err := os.ReadFile(filepath.Join(e.Config.Chain(), chainFile))
	if err != nil {
		return c, err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil {
		return c, err
	}
	if _, err := d.Token(); err != io.EOF || c.TimeoutSeconds < 1 || c.MaxLagSeconds < 1 || c.PollMS < 1 || c.MaxAnswerBytes < 1 {
		return c, ErrValue
	}
	return c, nil
}

func (e *Env) chainClient(l *ledger.Ledger) (*chain.Client, chainConfig, error) {
	c, err := e.chainConfig()
	if err != nil {
		return nil, c, err
	}
	pinned, err := anchortls.Pinned(c.AnchorKeys)
	if err != nil {
		return nil, c, err
	}
	tc := anchortls.Client([]byte(l.State().ChainID()), func() ([]fresh.Anchor, error) {
		set, err := anchortls.Anchors(l.State())
		return anchortls.With(set, pinned), err
	}, time.Now)
	cl, err := chain.New(c.RPC, time.Duration(c.TimeoutSeconds)*time.Second, c.MaxAnswerBytes, tc)
	return cl, c, err
}

func (e *Env) current(l *ledger.Ledger) error {
	if !e.chainMode() {
		return nil
	}
	c, err := e.chainConfig()
	if err != nil {
		return err
	}
	now, t, lag := e.Now(), l.Time(), uint64(c.MaxLagSeconds)
	if t > now+lag || now > t+lag {
		return fmt.Errorf("the chain's time %s differs from the clock %s by more than %d s: the anchor lags, lies or the chain halted",
			stamp(t), stamp(now), c.MaxLagSeconds)
	}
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
		l, err := e.ledger()
		if err != nil {
			return err
		}
		fmt.Fprintf(e.Out, "height %d, time %s\n", l.Height(), stamp(l.Time()))
		return nil
	case "submit":
		return e.submit()
	case "show":
		return e.show()
	case "regenesis":
		return e.chainRegenesis(args[1:])
	}
	return ErrUsage
}

func writeChainConfig(path string, c *chainConfig) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o600)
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
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (e *Env) chainGenesis(args []string) error {
	fs := newFlags("chain genesis")
	id := fs.String("chain", "writ", "chain id")
	roots := fs.String("root", "", "root key names")
	threshold := fs.Uint("threshold", 1, "root threshold")
	at := fs.Uint64("time", 0, "genesis time, unix (default now)")
	out := fs.String("out", "", "file to write")
	name := fs.String("name", "", "the network's DNS label")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *out == "" || *threshold > 255 {
		return ErrValue
	}
	g := genesis.Genesis{ChainID: *id, Time: *at, Params: params.Default(), Threshold: uint8(*threshold)}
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
	if len(g.RootKeys) == 0 || int(g.Threshold)*2 <= len(g.RootKeys) {
		return fmt.Errorf("chain genesis: the threshold must be above half of the root keys: %w", ErrValue)
	}
	b, err := genesis.Marshal(&g)
	if err != nil {
		return err
	}
	if err := writeExclusive(*out, b); err != nil {
		return err
	}
	fmt.Fprintf(e.Out, "genesis of %s at %s, without anchors, in %s\n", g.ChainID, stamp(g.Time), *out)
	return nil
}

func (e *Env) chainInit(args []string) error {
	fs := newFlags("chain init")
	file := fs.String("genesis", "", "genesis.json of an anchor")
	rpc := fs.String("rpc", "", "RPC address of an anchor")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if _, err := os.Stat(e.Config.Dev()); err == nil {
		return errors.New("chain init: a dev chain exists in this home")
	}
	if !chain.ValidURL(*rpc) {
		return chain.ErrURL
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
	if rg, ok := regen.ParseGenesis(appState); ok {
		r, s, _, err := rg.Open()
		if err != nil {
			return err
		}
		if string(r.ChainID) != chainID {
			return genesis.ErrInvalid
		}
		if err := initBase(e.Config.Chain(), s, r, *rpc); err != nil {
			os.RemoveAll(e.Config.Chain())
			return err
		}
		fmt.Fprintf(e.Out, "chain %s from block %d via %s\n", chainID, r.Height, *rpc)
		return nil
	}
	g, err := genesis.Parse(appState)
	if err != nil {
		return err
	}
	if g.ChainID != chainID {
		return genesis.ErrInvalid
	}
	if err := ledger.Init(e.Config.Chain(), &g); err != nil {
		return err
	}
	cfg := defaultChainConfig(*rpc)
	if err := writeChainConfig(filepath.Join(e.Config.Chain(), chainFile), &cfg); err != nil {
		os.RemoveAll(e.Config.Chain())
		return err
	}
	fmt.Fprintf(e.Out, "chain %s via %s\n", chainID, *rpc)
	return nil
}

func (e *Env) follow(l *ledger.Ledger) error {
	return e.followTo(l, 0)
}

func (e *Env) followTo(l *ledger.Ledger, need int64) error {
	c, cfg, err := e.chainClient(l)
	if err != nil {
		return err
	}
	ctx := context.Background()
	deadline := time.Now().Add(c.Timeout())
	top, err := c.Height(ctx)
	for err == nil && top <= need && time.Now().Before(deadline) {
		time.Sleep(time.Duration(cfg.PollMS) * time.Millisecond)
		top, err = c.Height(ctx)
	}
	if err != nil {
		return fmt.Errorf("%w: %w", errUnreachable, err)
	}
	if top <= need {
		return fmt.Errorf("%w: no block after %d", errUnreachable, need)
	}
	if top < 0 || l.Height() >= uint64(top) {
		return nil
	}
	cur, err := c.Block(ctx, int64(l.Height())+1)
	if err != nil {
		return fmt.Errorf("%w: %w", errUnreachable, err)
	}
	if cur.AppHash != l.State().AppHash() {
		return ledger.ErrDiverged
	}
	for h := int64(l.Height()) + 1; h < top; h++ {
		next, err := c.Block(ctx, h+1)
		if err != nil {
			return fmt.Errorf("%w: %w", errUnreachable, err)
		}
		if err := l.Follow(cur.Txs, cur.Time, next.AppHash); err != nil {
			return fmt.Errorf("block %d: %w", h, err)
		}
		cur = next
	}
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
	c, _, err := e.chainClient(l)
	if err != nil {
		return err
	}
	if err := e.current(l); err != nil {
		return err
	}
	q := e.queue()
	ps, err := e.collect(l, q, false)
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
	failed := map[op.KeyID]string{}
	var last int64
	for _, p := range ps {
		author := p.d.Op.Author
		ref := e.nameOf(author) + ":" + p.name
		if first, ok := failed[author]; ok && !p.d.Op.Kind.IsRevoke() {
			fmt.Fprintf(e.Out, "  %s not sent: %s was rejected\n", ref, first)
			continue
		}
		tx, err := p.d.AppendEnvelope(nil, int(threshold))
		if err != nil {
			return err
		}
		res, err := c.Commit(context.Background(), tx)
		if err != nil {
			return fmt.Errorf("%s: %w", ref, err)
		}
		if !res.OK {
			reason := res.CheckLog
			if reason == "" {
				reason = res.Log
			}
			fmt.Fprintf(e.Out, "  %s rejected: %s\n", ref, reason)
			if !p.d.Op.Kind.IsRevoke() {
				failed[author] = ref
			}
			continue
		}
		fmt.Fprintf(e.Out, "  %s applied in block %d\n", ref, res.Height)
		last = max(last, res.Height)
		if err := q.Done(author, p.name); err != nil {
			return err
		}
	}
	return e.followTo(l, last)
}

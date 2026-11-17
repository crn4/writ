package cli

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/crn4/writ/chain"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/optext"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/regen"
	"github.com/crn4/writ/regenfile"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/snapshot"
	"github.com/crn4/writ/state"
)

const (
	baseChunkLog   = 10
	baseChunkBytes = 15 << 20
)

func (e *Env) regen(args []string) error {
	if len(args) == 0 {
		return ErrUsage
	}
	switch args[0] {
	case "draft":
		return e.regenDraft(args[1:])
	case "sign":
		return e.regenSign(args[1:])
	case "show":
		if len(args) != 2 {
			return ErrUsage
		}
		lim := params.Default().Limits
		r, err := readRecord(args[1], &lim)
		if err != nil {
			return err
		}
		e.describeRecord(r)
		return nil
	}
	return ErrUsage
}

func readRecord(path string, lim *op.Limits) (*regen.Record, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return regen.Decode(b, lim)
}

func (e *Env) describeRecord(r *regen.Record) {
	fmt.Fprintf(e.Out, "Regenesis %d: chain %s from height %d (header %x, AppHash %x), genesis time %s, app version %d\n",
		r.Number, r.ChainID, r.Height, r.HeaderHash[:8], r.AppHash[:8], optext.Stamp(r.GenesisTime), r.AppVersion)
	for c := r.Anchors.Cursor(); c.Next(); {
		a := c.Anchor()
		fmt.Fprintf(e.Out, "  anchor %x freshness %x%s\n", a.Validator[:], a.Freshness.Bytes, optext.Endpoint(a))
	}
	for _, s := range r.RootSigs {
		fmt.Fprintf(e.Out, "  signed by root key %d\n", s.Index)
	}
}

func parseAnchors(spec string) (op.Anchors, error) {
	as, err := anchorList(spec)
	if err != nil {
		return op.Anchors{}, err
	}
	return op.NewAnchors(as...)
}

func anchorList(spec string) ([]op.Anchor, error) {
	var as []op.Anchor
	for _, item := range split(spec) {
		item, at, addressed := strings.Cut(item, "@")
		v, f, ok := strings.Cut(item, ":")
		if !ok {
			return nil, fmt.Errorf("anchor %q: want VALIDATOR-HEX:FRESHNESS-HEX[@IP:PORT/P2P-PORT/NODE-ID-HEX]: %w", item, ErrValue)
		}
		key, err := validator(v)
		if err != nil {
			return nil, err
		}
		raw, err := hex.DecodeString(f)
		if err != nil {
			return nil, fmt.Errorf("freshness key %q: %w", f, ErrValue)
		}
		if _, err := sig.ParsePublicKey(sig.Ed25519, raw); err != nil {
			return nil, fmt.Errorf("freshness key %q: %w", f, ErrValue)
		}
		pk, err := op.NewPubKey(sig.Ed25519, raw)
		if err != nil {
			return nil, err
		}
		a := op.Anchor{Validator: key, Freshness: pk}
		if addressed {
			e, err := endpointSpec(at)
			if err != nil {
				return nil, err
			}
			a.HasEndpoint, a.Endpoint = true, e
		}
		as = append(as, a)
	}
	return as, nil
}

func endpointSpec(spec string) (op.Endpoint, error) {
	bad := fmt.Errorf("anchor endpoint %q: want IP:PORT/P2P-PORT/NODE-ID-HEX: %w", spec, ErrValue)
	at, rest, ok := strings.Cut(spec, "/")
	p2p, node, ok2 := strings.Cut(rest, "/")
	if !ok || !ok2 {
		return op.Endpoint{}, bad
	}
	ap, err := netip.ParseAddrPort(at)
	if err != nil || ap.Port() == 0 || ap.Addr().Zone() != "" || ap.Addr().Is4In6() {
		return op.Endpoint{}, bad
	}
	port, err := strconv.ParseUint(p2p, 10, 16)
	if err != nil || port == 0 || port == uint64(ap.Port()) {
		return op.Endpoint{}, bad
	}
	e := op.Endpoint{Addr: addressOf(ap.Addr()), Port: ap.Port(), P2PPort: uint16(port)}
	if len(node) != 2*len(e.NodeID) {
		return op.Endpoint{}, bad
	}
	if _, err := hex.Decode(e.NodeID[:], []byte(node)); err != nil || e.NodeID == [20]byte{} {
		return op.Endpoint{}, bad
	}
	return e, nil
}

func (e *Env) regenDraft(args []string) error {
	fs := newFlags("regen draft")
	exportFile := fs.String("export", "", "state of the old chain at H, from writ-anchor export")
	id := fs.String("chain", "", "new chain id")
	anchors := fs.String("anchors", "", "new anchor set, VALIDATOR-HEX:FRESHNESS-HEX[@IP:PORT/P2P-PORT/NODE-ID-HEX],...")
	at := fs.Uint64("time", 0, "genesis time of the new chain, unix (default now)")
	out := fs.String("out", "", "record file to write")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *out == "" || *id == "" {
		return ErrValue
	}
	b, err := os.ReadFile(*exportFile)
	if err != nil {
		return err
	}
	x, err := regenfile.DecodeExport(b)
	if err != nil {
		return err
	}
	s, err := x.File.State()
	if err != nil {
		return err
	}
	as, err := parseAnchors(*anchors)
	if err != nil {
		return err
	}
	r := &regen.Record{Number: s.Control().Regenesis + 1, ChainID: []byte(*id), AppVersion: s.Version(x.File.Time), Anchors: as,
		Height: x.File.Height, HeaderHash: x.HeaderHash, AppHash: x.File.AppHash, GenesisTime: *at}
	if r.GenesisTime == 0 {
		r.GenesisTime = max(e.Now(), x.File.Time)
	}
	r.RootSigs = nil
	if err := r.Verify(s, x.File.Time); err != nil && !errors.Is(err, regen.ErrSignature) {
		return err
	}
	if err := writeExclusive(*out, r.Append(nil)); err != nil {
		return err
	}
	e.describeRecord(r)
	return nil
}

func (e *Env) regenSign(args []string) error {
	if len(args) == 0 {
		return ErrUsage
	}
	path := args[0]
	fs := newFlags("regen sign")
	name := fs.String("key", "", "root key name")
	if err := parseFlags(fs, args[1:]); err != nil {
		return err
	}
	l, err := e.ledger()
	if err != nil {
		return err
	}
	lim := l.State().Params().Limits
	r, err := readRecord(path, &lim)
	if err != nil {
		return err
	}
	id, err := e.id(*name)
	if err != nil {
		return err
	}
	s := l.State()
	roots, _ := s.Root()
	index := -1
	for i, k := range roots {
		if s.Key(k).ID == id {
			index = i
		}
	}
	if index < 0 {
		return fmt.Errorf("regen sign: %s is not a root key: %w", *name, ErrValue)
	}
	e.describeRecord(r)
	k, err := e.private(*name)
	if err != nil {
		return err
	}
	if err := r.Sign(&k, uint8(index), e.Rand); err != nil {
		return err
	}
	if err := writeReplace(path, r.Append(nil)); err != nil {
		return err
	}
	fmt.Fprintf(e.Out, "signed with root key %d\n", index)
	return nil
}

func (e *Env) chainRegenesis(args []string) error {
	fs := newFlags("chain regenesis")
	file := fs.String("record", "", "signed Regenesis record")
	rpcs := fs.String("rpc", "", "addresses of the new chain's anchors, at least one")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	rpc, err := parseRPC(*rpcs)
	if err != nil {
		return err
	}
	if !e.chainMode() {
		return errors.New("chain regenesis: no chain; run writ chain init")
	}
	l, err := e.ledger()
	if err != nil {
		return err
	}
	lim := l.State().Params().Limits
	r, err := readRecord(*file, &lim)
	if err != nil {
		return err
	}
	old := e.Config.Chain() + fmt.Sprintf(".%d", r.Number-1)
	if _, err := os.Stat(old); !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("chain regenesis: %s exists", old)
	}
	if l.Height() > r.Height {
		return fmt.Errorf("chain regenesis: this home applied block %d past H = %d of the old chain; it needs a trusted header", l.Height(), r.Height)
	}
	if l.Height()+1 == r.Height {
		if err := r.VerifyRoot(l.State()); err != nil {
			return err
		}
		b, err := e.lastBlock(l, int64(r.Height))
		if err != nil {
			return err
		}
		if err := l.Follow(b.Txs, b.Time, r.AppHash); err != nil {
			return fmt.Errorf("chain regenesis: block %d: %w", r.Height, err)
		}
	}
	if l.Height() != r.Height {
		return fmt.Errorf("chain regenesis: this home is at block %d; follow the old chain up to %d first", l.Height(), r.Height-1)
	}
	s := l.State()
	if err := r.Verify(s, l.Time()); err != nil {
		return err
	}
	r.Apply(s)
	dir := e.Config.Chain()
	next := dir + ".new"
	if err := os.RemoveAll(next); err != nil {
		return err
	}
	cfg := defaultChainConfig(rpc)
	if err := initBase(next, s, r, &cfg); err != nil {
		os.RemoveAll(next)
		return err
	}
	if err := os.Rename(dir, old); err != nil {
		os.RemoveAll(next)
		return err
	}
	if err := os.Rename(next, dir); err != nil {
		os.Rename(old, dir)
		return err
	}
	fmt.Fprintf(e.Out, "switched to chain %s from block %d; the old chain is in %s\n", r.ChainID, r.Height, old)
	return nil
}

func (e *Env) lastBlock(l *ledger.Ledger, height int64) (chain.Block, error) {
	cfg, err := e.chainConfig()
	if err != nil {
		return chain.Block{}, err
	}
	clients, err := e.clients(l, &cfg)
	if err != nil {
		return chain.Block{}, err
	}
	var errs []error
	for _, c := range clients {
		b, err := c.Block(context.Background(), height)
		if err == nil {
			return b, nil
		}
		errs = append(errs, err)
	}
	return chain.Block{}, errors.Join(errs...)
}

func initBase(dir string, s *state.State, r *regen.Record, cfg *chainConfig) error {
	var tk snapshot.Taker
	base := tk.File(s, r.Height, r.GenesisTime, baseChunkLog, baseChunkBytes)
	if err := ledger.InitBase(dir, &base); err != nil {
		return err
	}
	return writeChainConfig(filepath.Join(dir, chainFile), cfg)
}

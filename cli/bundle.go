package cli

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"

	"github.com/crn4/writ/bundle"
	"github.com/crn4/writ/chain"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/dns"
	"github.com/crn4/writ/endpoint"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

var errNoHead = errors.New("no verified head; the anchors are not reachable")

func (e *Env) chainBundle(args []string) error {
	fs := newFlags("chain bundle")
	out := fs.String("out", "", "file to write (optional)")
	server := fs.String("server", "", "the server node: its Enroll, NAME:COUNTER[.INDEX]")
	at := fs.String("endpoint", "", "the server's WireGuard address, IP:PORT")
	rpc := fs.String("rpc", "", "the anchor's TLS service (default: the first of chain.json)")
	via := fs.String("relay", "", "the anchor's relay, IP:PORT (optional)")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *server == "" || *at == "" {
		return ErrUsage
	}
	if !e.chainMode() {
		return errors.New("chain bundle: no chain; run writ chain init")
	}
	cfg, err := e.chainConfig()
	if err != nil {
		return err
	}
	url := cfg.RPC[0]
	if *rpc != "" {
		url = *rpc
	}
	url = strings.TrimSuffix(url, "/")
	if !chain.ValidURL(url) {
		return chain.ErrURL
	}
	ep, err := netip.ParseAddrPort(*at)
	if err != nil || !endpoint.Valid(ep) {
		return fmt.Errorf("endpoint %q: want a unicast IP:PORT: %w", *at, ErrValue)
	}
	if *via != "" {
		r, err := netip.ParseAddrPort(*via)
		if err != nil || !endpoint.Valid(r) {
			return fmt.Errorf("relay %q: want a unicast IP:PORT: %w", *via, ErrValue)
		}
		*via = r.String()
	}
	ref, err := e.factRef(*server)
	if err != nil {
		return err
	}
	l, head, err := e.ledgerAt()
	if err != nil {
		return err
	}
	s := l.State()
	f, ok := s.FactByRef(ref)
	raw, b, err := e.buildBundle(l, head, &cfg, url, f, ok, ep, *via)
	if err != nil {
		return fmt.Errorf("chain bundle: %s: %w", *server, err)
	}
	if *out != "" {
		if err := writeExclusive(*out, raw); err != nil {
			return err
		}
	}
	saved, err := e.chainConfig()
	if err != nil {
		return err
	}
	saved.Entry = &entryConfig{URL: url, Server: b.Server.Node, Endpoint: ep.String(), Relay: b.Relay}
	if err := saved.Entry.valid(); err != nil {
		return err
	}
	if err := writeChainConfig(filepath.Join(e.Config.Chain(), chainFile), &saved); err != nil {
		return err
	}
	fmt.Fprintf(e.Out, "network %s, chain %s, anchor %s\ntrusting block %d (%x)\nserver %s at %s, WireGuard %s\n",
		b.Network, s.ChainID(), url, head.Height, head.Hash, b.Server.Name, b.Server.Address, ep)
	if b.Relay != "" {
		fmt.Fprintf(e.Out, "relay %s\n", b.Relay)
	}
	if *out != "" {
		fmt.Fprintf(e.Out, "in %s\n", *out)
	}
	fmt.Fprintln(e.Out, "writ invite uses this server from now on")
	return nil
}

func (e *Env) buildBundle(l *ledger.Ledger, head Head, cfg *chainConfig, url string, f state.FID, found bool, ep netip.AddrPort, relay string) ([]byte, *bundle.Bundle, error) {
	s := l.State()
	if s.Control().Regenesis != 0 {
		return nil, nil, errors.New("a device cannot follow a chain started by Regenesis")
	}
	if head.Height == 0 {
		return nil, nil, errNoHead
	}
	if !found || s.Fact(f).Kind != state.FactNode || !s.FactInForce(f, e.chainTime(l)) {
		return nil, nil, errors.New("the server is not a node in force")
	}
	name, ok := dns.Name(s, f)
	if !ok {
		return nil, nil, errors.New("the server holds no name")
	}
	k := s.Key(s.Node(f).Key)
	node, err := op.NewPubKey(k.Alg, k.Raw())
	if err != nil {
		return nil, nil, err
	}
	keys, err := anchorKeys(s, cfg.AnchorKeys)
	if err != nil {
		return nil, nil, err
	}
	g := l.Genesis()
	gj, err := genesis.Marshal(&g)
	if err != nil {
		return nil, nil, err
	}
	addr := netip.AddrFrom16(dataplane.Address(g.Params.NetworkPrefix, node.Bytes))
	b := bundle.Bundle{Version: bundle.Version, Network: string(g.Params.NetworkName.Bytes()), Genesis: gj, Anchor: bundle.Anchor{URL: url, Keys: keys},
		TrustHeight: head.Height, TrustHash: hex.EncodeToString(head.Hash[:]),
		Server: bundle.Server{Node: genesis.KeyOf(node), Endpoint: ep.String(), Address: addr.String(), Name: name}, Relay: relay}
	raw, err := bundle.Marshal(&b)
	if err != nil {
		return nil, nil, err
	}
	return raw, &b, nil
}

func anchorKeys(s *state.State, pinned []genesis.Key) ([]genesis.Key, error) {
	var out []genesis.Key
	for _, a := range s.Control().Anchors {
		k := s.Key(a.Freshness)
		p, err := op.NewPubKey(k.Alg, k.Raw())
		if err != nil {
			return nil, err
		}
		out = append(out, genesis.KeyOf(p))
	}
	for _, p := range pinned {
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	if len(out) > bundle.MaxKeys {
		return nil, fmt.Errorf("more than %d anchor keys: %w", bundle.MaxKeys, ErrValue)
	}
	return out, nil
}

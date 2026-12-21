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
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/dns"
	"github.com/crn4/writ/endpoint"
	"github.com/crn4/writ/fresh"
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
	rpc := fs.String("rpc", "", "the anchors' TLS services, comma-separated (default: rpc of chain.json); the anchors with an address in the state are added, and once every anchor has one only they are taken")
	via := fs.String("relay", "", "each anchor's relay, IP:PORT, comma-separated in the order of -rpc, empty for none (optional); once every anchor has an address in the state, only the port is taken")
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
	ep, err := netip.ParseAddrPort(*at)
	if err != nil || !endpoint.Valid(ep) {
		return fmt.Errorf("endpoint %q: want a unicast IP:PORT: %w", *at, ErrValue)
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
	urls := cfg.RPC
	if *rpc != "" {
		urls = strings.Split(*rpc, ",")
	}
	var anchors, devices []bundle.Anchor
	if addressless(s) {
		if anchors, err = bundleAnchors(urls, *via); err != nil {
			return err
		}
		devices, err = rosterAnchors(s, anchors)
	} else {
		devices, err = stateAnchors(s, *via)
		anchors = devices
	}
	if err != nil {
		return fmt.Errorf("chain bundle: %w", err)
	}
	raw, b, err := e.buildBundle(l, head, &cfg, devices, f, ok, ep)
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
	saved.Entry = &entryConfig{Anchors: anchors, Server: b.Server.Node, Endpoint: ep.String()}
	if err := saved.Entry.valid(); err != nil {
		return err
	}
	if err := writeChainConfig(filepath.Join(e.Config.Chain(), chainFile), &saved); err != nil {
		return err
	}
	fmt.Fprintf(e.Out, "network %s, chain %s\ntrusting block %d (%x)\nserver %s at %s, WireGuard %s\n",
		b.Network, s.ChainID(), head.Height, head.Hash, b.Server.Name, b.Server.Address, ep)
	for _, a := range devices {
		if a.Relay != "" {
			fmt.Fprintf(e.Out, "anchor %s, relay %s\n", a.URL, a.Relay)
		} else {
			fmt.Fprintf(e.Out, "anchor %s\n", a.URL)
		}
	}
	if *out != "" {
		fmt.Fprintf(e.Out, "in %s\n", *out)
	}
	fmt.Fprintln(e.Out, "writ invite uses this server from now on")
	return nil
}

func bundleAnchors(urls []string, relays string) ([]bundle.Anchor, error) {
	var rs []string
	if relays != "" {
		rs = strings.Split(relays, ",")
		if len(rs) != len(urls) {
			return nil, fmt.Errorf("relay: one per anchor of -rpc, or of rpc in chain.json without -rpc (%d), empty for none, while an anchor has no address in the state: %w", len(urls), ErrValue)
		}
	}
	out := make([]bundle.Anchor, len(urls))
	for i, u := range urls {
		out[i].URL = strings.TrimSuffix(strings.TrimSpace(u), "/")
		if rs != nil {
			out[i].Relay = strings.TrimSpace(rs[i])
		}
		if _, err := bundle.CheckAnchors(out[i : i+1]); err != nil {
			return nil, fmt.Errorf("anchor %d (%s, relay %q): %w", i+1, out[i].URL, out[i].Relay, err)
		}
		if out[i].Relay != "" {
			out[i].Relay = netip.MustParseAddrPort(out[i].Relay).String()
		}
	}
	if _, err := bundle.CheckAnchors(out); err != nil {
		return nil, err
	}
	return out, nil
}

func (e *Env) buildBundle(l *ledger.Ledger, head Head, cfg *chainConfig, anchors []bundle.Anchor, f state.FID, found bool, ep netip.AddrPort) ([]byte, *bundle.Bundle, error) {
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
	if err := enoughAnchors(len(anchors), len(s.Control().Anchors)); err != nil {
		return nil, nil, err
	}
	g := l.Genesis()
	gj, err := genesis.Marshal(&g)
	if err != nil {
		return nil, nil, err
	}
	addr := netip.AddrFrom16(dataplane.Address(g.Params.NetworkPrefix, node.Bytes))
	b := bundle.Bundle{Version: bundle.Version, Network: string(g.Params.NetworkName.Bytes()), Genesis: gj, Anchors: anchors, AnchorKeys: keys,
		TrustHeight: head.Height, TrustHash: hex.EncodeToString(head.Hash[:]),
		Server: bundle.Server{Node: genesis.KeyOf(node), Endpoint: ep.String(), Address: addr.String(), Name: name}}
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

func enoughAnchors(listed, set int) error {
	if !fresh.OverThird(uint64(listed), uint64(set)) {
		return fmt.Errorf("the package names %d of the network's %d anchors; a device needs answers of more than a third of them: list them with writ chain bundle -rpc URL,URL,…", listed, set)
	}
	return nil
}

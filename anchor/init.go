package anchor

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"

	cmtcfg "github.com/cometbft/cometbft/config"
	"github.com/cometbft/cometbft/crypto"
	cmtjson "github.com/cometbft/cometbft/libs/json"
	"github.com/cometbft/cometbft/p2p"
	"github.com/cometbft/cometbft/privval"

	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/internal/osfile"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
)

var (
	ErrInitialized     = errors.New("anchor: the home already has a genesis or a node.json")
	ErrNoKeys          = errors.New("anchor: the home has no keys; run writ-anchor keys first")
	ErrNotAnchor       = errors.New("anchor: the genesis does not name this home's validator and freshness keys")
	ErrUsed            = errors.New("anchor: the home has signed or stored blocks; make a new home with writ-anchor keys in a new directory")
	ErrPeers           = errors.New("anchor: every other anchor needs one peer ID@IP:PORT and one pulse peer https://HOST:PORT")
	ErrJoinMember      = errors.New("anchor: the genesis names this home's keys; an anchor of the genesis is set up without -join")
	ErrJoinPeers       = errors.New("anchor: a joining anchor needs the current anchors as peers ID@IP:PORT and pulse peers https://HOST:PORT")
	ErrJoinAddress     = errors.New("anchor: a joining anchor needs -endpoint IP:PORT, a public address outside the network's prefix")
	ErrGenesisAddr     = errors.New("anchor: -endpoint is only for -join")
	ErrGenesisPeers    = errors.New("anchor: the genesis gives every anchor's endpoint; leave out -peers and -pulse-peers, which would stay dialed after their anchor is removed")
	ErrGenesisEndpoint = errors.New("anchor: this home does not match its endpoint in the genesis")
)

type Setup struct {
	Join       bool
	Endpoint   string
	P2P        string
	RPC        string
	Service    string
	Reflect    string
	Peers      []string
	PulsePeers []string
}

type Initialized struct {
	Anchor   genesis.Anchor
	Node     p2p.ID
	Genesis  [32]byte
	ChainID  string
	Endpoint op.Endpoint
}

func Init(home string, g *genesis.Genesis, s *Setup) (Initialized, error) {
	var out Initialized
	if !filepath.IsAbs(home) {
		return out, ErrConfig
	}
	cfg := cmtcfg.DefaultConfig()
	cfg.SetRoot(home)
	for _, f := range []string{filepath.Join(home, NodeFile), cfg.GenesisFile()} {
		if _, err := os.Lstat(f); err == nil {
			return out, ErrInitialized
		} else if !errors.Is(err, fs.ErrNotExist) {
			return out, err
		}
	}
	for _, f := range []string{cfg.PrivValidatorKeyFile(), cfg.PrivValidatorStateFile(), cfg.NodeKeyFile(), filepath.Join(home, FreshnessFile)} {
		if _, err := os.Lstat(f); errors.Is(err, fs.ErrNotExist) {
			return out, ErrNoKeys
		} else if err != nil {
			return out, err
		}
	}
	if err := unused(home, cfg); err != nil {
		return out, err
	}
	validator, err := validatorKey(cfg)
	if err != nil {
		return out, err
	}
	nk, err := p2p.LoadNodeKey(cfg.NodeKeyFile())
	if err != nil {
		return out, err
	}
	fresh, err := LoadFreshness(filepath.Join(home, FreshnessFile))
	if err != nil {
		return out, err
	}
	pub := fresh.Public()
	fresh.Wipe()
	fp, err := op.NewPubKey(pub.Alg(), pub.AppendBytes(nil))
	if err != nil {
		return out, err
	}
	out.Anchor = genesis.Anchor{Validator: hex.EncodeToString(validator), Freshness: genesis.KeyOf(fp)}
	out.Node = nk.ID()
	out.ChainID = g.ChainID
	i := slices.IndexFunc(g.Anchors, out.Anchor.Same)
	member := i >= 0
	addressed := member && g.Anchors[i].Endpoint != ""
	switch {
	case s.Join && member:
		return out, ErrJoinMember
	case !s.Join && !member:
		return out, ErrNotAnchor
	case !s.Join && s.Endpoint != "":
		return out, ErrGenesisAddr
	case s.Join && (len(s.Peers) == 0 || len(s.PulsePeers) == 0):
		return out, ErrJoinPeers
	case !s.Join && !addressed && (len(s.Peers) != len(g.Anchors)-1 || len(s.PulsePeers) != len(g.Anchors)-1):
		return out, ErrPeers
	case !s.Join && addressed && (len(s.Peers) != 0 || len(s.PulsePeers) != 0):
		return out, ErrGenesisPeers
	case g.AppVersion > fold.Rules:
		return out, ErrRules
	}
	if err := s.peers(out.Node); err != nil {
		return out, err
	}
	doc, err := CometGenesis(g)
	if err != nil {
		return out, err
	}
	nc := DefaultNodeConfig(home)
	if s.P2P != "" {
		nc.P2P = s.P2P
	}
	if s.RPC != "" {
		nc.RPC = s.RPC
	}
	if s.Service != "" {
		nc.Service = s.Service
	}
	if s.Reflect != "" {
		nc.Reflect = s.Reflect
	}
	nc.Peers, nc.PulsePeers = slices.Clone(s.Peers), slices.Clone(s.PulsePeers)
	if s.Join {
		var id nodeID
		if _, err := hex.Decode(id[:], []byte(out.Node)); err != nil {
			return out, err
		}
		ep, err := publicEndpoint(s.Endpoint, nc.P2P, id)
		if err != nil {
			return out, fmt.Errorf("%w: %v", ErrJoinAddress, err)
		}
		if !params.PublicAddress(&ep.Addr, g.Params.NetworkPrefix) {
			return out, ErrJoinAddress
		}
		if loopback(nc.P2P) {
			return out, fmt.Errorf("%w: the p2p address %q is a loopback address; the other anchors reach it at the endpoint's IP", ErrJoinAddress, nc.P2P)
		}
		if p, ok := peerAt(s.Peers, ep.Addr.Netip()); ok {
			return out, fmt.Errorf("%w: the peer %q is at the endpoint's IP; CometBFT takes one peer per IP, so an anchor on this IP is removed before another joins", ErrJoinAddress, p)
		}
		nc.PublicEndpoint, out.Endpoint = s.Endpoint, ep
	}
	if addressed {
		ep, err := ownEndpoint(g.Anchors[i].Endpoint, nc.P2P, nc.Service, out.Node)
		if err != nil {
			return out, err
		}
		nc.PublicEndpoint, out.Endpoint = netip.AddrPortFrom(ep.Addr.Netip(), ep.Port).String(), ep
	}
	if !s.Join && !addressed && len(g.Anchors) == 1 && !loopback(nc.P2P) {
		return out, fmt.Errorf("%w: a single anchor has no peers; give -p2p on a loopback address", ErrConfig)
	}
	if !loopback(nc.RPC) {
		return out, fmt.Errorf("%w: the RPC address %q is not a loopback address", ErrConfig, nc.RPC)
	}
	if err := nc.Validate(); err != nil {
		return out, err
	}
	b, err := cmtjson.MarshalIndent(doc, "", "  ")
	if err != nil {
		return out, err
	}
	if err := osfile.WriteAtomic(cfg.GenesisFile(), b, 0o644); err != nil {
		return out, err
	}
	if err := SaveNodeConfig(home, &nc); err != nil {
		os.Remove(cfg.GenesisFile())
		return out, err
	}
	out.Genesis = sha256.Sum256(b)
	return out, nil
}

func validatorKey(cfg *cmtcfg.Config) ([]byte, error) {
	kb, err := os.ReadFile(cfg.PrivValidatorKeyFile())
	if err != nil {
		return nil, err
	}
	var f struct {
		PubKey json.RawMessage `json:"pub_key"`
	}
	err = json.Unmarshal(kb, &f)
	clear(kb)
	var validator crypto.PubKey
	if err == nil && len(f.PubKey) > 0 {
		err = cmtjson.Unmarshal(f.PubKey, &validator)
	}
	if err != nil || validator == nil {
		return nil, ErrNoKeys
	}
	return validator.Bytes(), nil
}

func unused(home string, cfg *cmtcfg.Config) error {
	b, err := os.ReadFile(cfg.PrivValidatorStateFile())
	if err != nil {
		return err
	}
	var st privval.FilePVLastSignState
	if err := cmtjson.Unmarshal(b, &st); err != nil || st.Height != 0 || st.Round != 0 || st.Step != 0 {
		return ErrUsed
	}
	data, err := os.ReadDir(filepath.Dir(cfg.PrivValidatorStateFile()))
	if err != nil {
		return err
	}
	for _, e := range data {
		if e.Name() != filepath.Base(cfg.PrivValidatorStateFile()) {
			return ErrUsed
		}
	}
	if _, err := os.Lstat(filepath.Join(home, "writ")); !errors.Is(err, fs.ErrNotExist) {
		return ErrUsed
	}
	return nil
}

func loopback(addr string) bool {
	u, err := url.Parse(addr)
	if err != nil || u.Scheme != "tcp" {
		return false
	}
	ap, err := netip.ParseAddrPort(u.Host)
	return err == nil && ap.Addr().IsLoopback()
}

func peerAt(peers []string, ip netip.Addr) (string, bool) {
	for _, p := range peers {
		if c, err := parsePeer(p); err == nil && c.addr.Addr() == ip {
			return p, true
		}
	}
	return "", false
}

func (s *Setup) peers(own p2p.ID) error {
	ids := []string{strings.ToLower(string(own))}
	for _, p := range s.Peers {
		if strings.Contains(p, "://") {
			return fmt.Errorf("%w: %q: write a peer as ID@HOST:PORT", ErrPeers, p)
		}
		a, err := p2p.NewNetAddressString(p)
		if err != nil {
			return fmt.Errorf("%w: %q: %v", ErrPeers, p, err)
		}
		id := strings.ToLower(string(a.ID))
		if string(a.ID) != id || slices.Contains(ids, id) {
			return fmt.Errorf("%w: %q: this anchor's own ID, an ID twice, or not in lower case", ErrPeers, p)
		}
		ids = append(ids, id)
	}
	var hosts []string
	for _, p := range s.PulsePeers {
		u, err := url.Parse(p)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || u.User != nil ||
			slices.Contains(hosts, strings.ToLower(u.Host)) {
			return fmt.Errorf("%w: %q", ErrPeers, p)
		}
		hosts = append(hosts, strings.ToLower(u.Host))
	}
	return nil
}

func (i *Initialized) Spec() (string, error) {
	pk, err := i.Anchor.Freshness.PubKey()
	if err != nil {
		return "", err
	}
	e := &i.Endpoint
	if e.Port == 0 {
		return fmt.Sprintf("%s:%x", i.Anchor.Validator, pk.Bytes), nil
	}
	return fmt.Sprintf("%s:%x@%s/%d/%x@%s", i.Anchor.Validator, pk.Bytes, netip.AddrPortFrom(e.Addr.Netip(), e.Port), e.P2PPort, e.NodeID[:], i.ChainID), nil
}

func ownEndpoint(spec, listen, service string, node p2p.ID) (op.Endpoint, error) {
	want, err := op.ParseEndpoint(spec)
	if err != nil {
		return op.Endpoint{}, err
	}
	var id nodeID
	if _, err := hex.Decode(id[:], []byte(node)); err != nil {
		return op.Endpoint{}, err
	}
	if loopback(listen) {
		return op.Endpoint{}, fmt.Errorf("%w: the p2p address %q is a loopback address; the other anchors reach it at %s from the genesis", ErrGenesisEndpoint, listen, spec)
	}
	ep, err := publicEndpoint(netip.AddrPortFrom(want.Addr.Netip(), want.Port).String(), listen, id)
	if err != nil || ep != want {
		return op.Endpoint{}, fmt.Errorf("%w: the genesis gives this anchor %s, but its node ID is %s and -p2p %q", ErrGenesisEndpoint, spec, node, listen)
	}
	if port, err := listenPort(service); err != nil || port != want.Port {
		return op.Endpoint{}, fmt.Errorf("%w: the genesis gives this anchor the service port %d, but -service is %q", ErrGenesisEndpoint, want.Port, service)
	}
	return ep, nil
}

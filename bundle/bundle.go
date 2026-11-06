package bundle

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"strings"

	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/chain"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/endpoint"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

const (
	Version  = 1
	MaxSize  = 1 << 20
	MaxKeys  = 16
	zoneTail = ".internal"
)

var ErrInvalid = errors.New("bundle: invalid network package")

type Anchor struct {
	URL  string        `json:"url"`
	Keys []genesis.Key `json:"keys"`
}

type Server struct {
	Node     genesis.Key `json:"node"`
	Endpoint string      `json:"endpoint"`
	Address  string      `json:"address"`
	Name     string      `json:"name"`
}

type Bundle struct {
	Version     int             `json:"version"`
	Network     string          `json:"network"`
	Genesis     json.RawMessage `json:"genesis"`
	Anchor      Anchor          `json:"anchor"`
	TrustHeight uint64          `json:"trust_height"`
	TrustHash   string          `json:"trust_hash"`
	Server      Server          `json:"server"`
	Relay       string          `json:"relay,omitempty"`
}

type Network struct {
	Genesis     genesis.Genesis
	Name        string
	URL         string
	Keys        []genesis.Key
	TrustHeight uint64
	TrustHash   [32]byte
	Server      op.PubKey
	Endpoint    netip.AddrPort
	Address     netip.Addr
	ServerName  string
	Relay       netip.AddrPort
}

func Marshal(b *Bundle) ([]byte, error) {
	out, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return nil, err
	}
	out = append(out, '\n')
	if _, err := Parse(out); err != nil {
		return nil, err
	}
	return out, nil
}

func Parse(raw []byte) (*Network, error) {
	if len(raw) > MaxSize {
		return nil, ErrInvalid
	}
	var b Bundle
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&b); err != nil {
		return nil, ErrInvalid
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, ErrInvalid
	}
	return b.check()
}

func (b *Bundle) check() (*Network, error) {
	if b.Version != Version || b.TrustHeight == 0 || b.TrustHeight > 1<<62 || !chain.ValidURL(b.Anchor.URL) || strings.HasSuffix(b.Anchor.URL, "/") ||
		len(b.Anchor.Keys) == 0 || len(b.Anchor.Keys) > MaxKeys {
		return nil, ErrInvalid
	}
	g, err := genesis.Parse(b.Genesis)
	if err != nil || string(g.Params.NetworkName.Bytes()) != b.Network {
		return nil, ErrInvalid
	}
	if _, err := g.State(); err != nil {
		return nil, ErrInvalid
	}
	n := &Network{Genesis: g, Name: b.Network, URL: b.Anchor.URL, Keys: b.Anchor.Keys, TrustHeight: b.TrustHeight, ServerName: b.Server.Name}
	h, err := hex.DecodeString(b.TrustHash)
	if err != nil || len(h) != len(n.TrustHash) {
		return nil, ErrInvalid
	}
	copy(n.TrustHash[:], h)
	if _, err := anchortls.Pinned(b.Anchor.Keys); err != nil {
		return nil, ErrInvalid
	}
	if n.Server, err = b.Server.Node.PubKey(); err != nil {
		return nil, ErrInvalid
	}
	if _, err := sig.ParsePublicKey(n.Server.Alg, n.Server.Bytes); err != nil {
		return nil, ErrInvalid
	}
	if n.Endpoint, err = netip.ParseAddrPort(b.Server.Endpoint); err != nil || !endpoint.Valid(n.Endpoint) {
		return nil, ErrInvalid
	}
	n.Address = netip.AddrFrom16(dataplane.Address(g.Params.NetworkPrefix, n.Server.Bytes))
	if a, err := netip.ParseAddr(b.Server.Address); err != nil || a != n.Address {
		return nil, ErrInvalid
	}
	if !ValidName(b.Server.Name, b.Network) {
		return nil, ErrInvalid
	}
	if b.Relay != "" {
		if n.Relay, err = netip.ParseAddrPort(b.Relay); err != nil || !endpoint.Valid(n.Relay) {
			return nil, ErrInvalid
		}
	}
	return n, nil
}

func ValidName(name, network string) bool {
	rel, ok := strings.CutSuffix(name, "."+network+zoneTail)
	if !ok || rel == "" || len(name) > 253 {
		return false
	}
	for l := range strings.SplitSeq(rel, ".") {
		if l == "" || len(l) > 63 || strings.Trim(l, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
			return false
		}
	}
	return true
}

func (n *Network) ChainID() []byte { return []byte(n.Genesis.ChainID) }

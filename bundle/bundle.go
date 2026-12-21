package bundle

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/endpoint"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
)

const (
	Version    = 2
	maxSize    = 1 << 20
	MaxKeys    = 16
	maxAnchors = 16
	zoneTail   = ".internal"
)

var (
	ErrInvalid   = errors.New("bundle: invalid network package")
	ErrVersion1  = fmt.Errorf("%w: version 1, with a single anchor; make a new one with writ chain bundle", ErrInvalid)
	ErrAnchors   = fmt.Errorf("%w: 1 to %d anchors, each once", ErrInvalid, maxAnchors)
	ErrAnchorURL = fmt.Errorf("%w: an anchor's address is not https://IP:PORT outside 100.64.0.0/10, without a path", ErrInvalid)
	ErrRelay     = fmt.Errorf("%w: a relay is not a unicast IP:PORT outside 100.64.0.0/10", ErrInvalid)
	ErrRelayPort = fmt.Errorf("%w: the relays listen on different ports; a network has one relay port", ErrInvalid)
)

func CheckAnchors(as []Anchor) ([]Entry, error) {
	if len(as) == 0 || len(as) > maxAnchors {
		return nil, ErrAnchors
	}
	out := make([]Entry, len(as))
	seen := make([]netip.AddrPort, len(as))
	for i, a := range as {
		h, ok := AnchorAddress(a.URL)
		if !ok {
			return nil, ErrAnchorURL
		}
		for j := range out[:i] {
			if seen[j] == h {
				return nil, ErrAnchors
			}
		}
		seen[i] = h
		out[i].URL = a.URL
		if a.Relay != "" {
			r, err := CheckRelay(a.Relay)
			if err != nil {
				return nil, err
			}
			if j := slices.IndexFunc(out[:i], func(e Entry) bool { return e.Relay.IsValid() }); j >= 0 && out[j].Relay.Port() != r.Port() {
				return nil, ErrRelayPort
			}
			out[i].Relay = r
		}
	}
	return out, nil
}

func CheckRelay(relay string) (netip.AddrPort, error) {
	r, err := netip.ParseAddrPort(relay)
	if err != nil || !endpoint.Valid(r) || params.CarrierGrade.Contains(r.Addr().Unmap()) {
		return netip.AddrPort{}, ErrRelay
	}
	return r, nil
}

type Anchor struct {
	URL   string `json:"url"`
	Relay string `json:"relay,omitempty"`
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
	Anchors     []Anchor        `json:"anchors"`
	AnchorKeys  []genesis.Key   `json:"anchor_keys"`
	TrustHeight uint64          `json:"trust_height"`
	TrustHash   string          `json:"trust_hash"`
	Server      Server          `json:"server"`
}

type Entry struct {
	URL   string
	Relay netip.AddrPort
}

type Network struct {
	Genesis     genesis.Genesis
	Name        string
	Anchors     []Entry
	Keys        []genesis.Key
	TrustHeight uint64
	TrustHash   [32]byte
	Server      op.PubKey
	Endpoint    netip.AddrPort
	Address     netip.Addr
	ServerName  string
}

func (n *Network) URLs() []string {
	out := make([]string, len(n.Anchors))
	for i := range n.Anchors {
		out[i] = n.Anchors[i].URL
	}
	return out
}

func (n *Network) Relays() []netip.AddrPort {
	var out []netip.AddrPort
	for i := range n.Anchors {
		if r := n.Anchors[i].Relay; r.IsValid() && !slices.Contains(out, r) {
			out = append(out, r)
		}
	}
	return out
}

func (n *Network) RelayPort() uint16 {
	for i := range n.Anchors {
		if r := n.Anchors[i].Relay; r.IsValid() {
			return r.Port()
		}
	}
	return 0
}

func (n *Network) HasURL(url string) bool {
	for i := range n.Anchors {
		if n.Anchors[i].URL == url {
			return true
		}
	}
	return false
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
	if len(raw) > maxSize {
		return nil, ErrInvalid
	}
	var v struct {
		Version int `json:"version"`
	}
	if json.Unmarshal(raw, &v) == nil && v.Version == 1 {
		return nil, ErrVersion1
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
	if b.Version != Version || b.TrustHeight == 0 || b.TrustHeight > 1<<62 || len(b.AnchorKeys) == 0 || len(b.AnchorKeys) > MaxKeys {
		return nil, ErrInvalid
	}
	entries, err := CheckAnchors(b.Anchors)
	if err != nil {
		return nil, err
	}
	g, err := genesis.Parse(b.Genesis)
	if err != nil || string(g.Params.NetworkName.Bytes()) != b.Network {
		return nil, ErrInvalid
	}
	if _, err := g.State(); err != nil {
		return nil, ErrInvalid
	}
	n := &Network{Genesis: g, Name: b.Network, Anchors: entries, Keys: b.AnchorKeys, TrustHeight: b.TrustHeight, ServerName: b.Server.Name}
	h, err := hex.DecodeString(b.TrustHash)
	if err != nil || len(h) != len(n.TrustHash) {
		return nil, ErrInvalid
	}
	copy(n.TrustHash[:], h)
	if _, err := anchortls.Pinned(b.AnchorKeys); err != nil {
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
	if !validName(b.Server.Name, b.Network) {
		return nil, ErrInvalid
	}
	return n, nil
}

func validName(name, network string) bool {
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

func ValidURL(addr string) bool {
	u, err := url.Parse(addr)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.Port() != "" && u.User == nil && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" &&
		(u.Path == "" || u.Path == "/")
}

func AnchorAddress(s string) (netip.AddrPort, bool) {
	u, err := url.Parse(s)
	if err != nil || !ValidURL(s) || u.Path != "" {
		return netip.AddrPort{}, false
	}
	h, err := netip.ParseAddrPort(u.Host)
	if err != nil || !endpoint.Valid(h) || params.CarrierGrade.Contains(h.Addr().Unmap()) {
		return netip.AddrPort{}, false
	}
	return h, true
}

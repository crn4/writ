package mobile

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/netip"
	"strings"

	"github.com/crn4/writ/agent/keys"
	"github.com/crn4/writ/bundle"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/draft"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/optext"
)

const maxDraft = 1 << 20

var (
	ErrForeign = errors.New("mobile: not an Enroll of these keys in this network")
	ErrDraft   = errors.New("mobile: the draft is too long")
)

func Generate() ([]byte, error) {
	k, err := keys.Generate(rand.Reader)
	if err != nil {
		return nil, err
	}
	return k.Append(nil), nil
}

type Public struct {
	Node      string `json:"node"`
	WireGuard string `json:"wireguard"`
}

func PublicKeys(rawKeys []byte) (Public, error) {
	k, err := keys.Parse(rawKeys)
	if err != nil {
		return Public{}, err
	}
	wg := k.WireGuardPublic()
	return Public{Node: nodeString(k.NodePublic()), WireGuard: hex.EncodeToString(wg[:])}, nil
}

type Info struct {
	Network     string `json:"network"`
	ChainID     string `json:"chain_id"`
	Anchor      string `json:"anchor"`
	TrustHeight uint64 `json:"trust_height"`
	TrustHash   string `json:"trust_hash"`
	Server      string `json:"server"`
	ServerName  string `json:"server_name"`
	Endpoint    string `json:"endpoint"`
	Prefix      string `json:"prefix"`
	DNS         string `json:"dns_server"`
	Domain      string `json:"match_domain"`
	Address     string `json:"address,omitempty"`
	Relay       string `json:"relay,omitempty"`
	MTU         int    `json:"mtu"`
}

func Inspect(rawBundle, rawKeys []byte) (Info, error) {
	n, err := bundle.Parse(rawBundle)
	if err != nil {
		return Info{}, err
	}
	prefix := n.Genesis.Params.NetworkPrefix
	var base [16]byte
	copy(base[:], prefix[:])
	info := Info{Network: n.Name, ChainID: n.Genesis.ChainID, Anchor: n.URL, TrustHeight: n.TrustHeight, TrustHash: hex.EncodeToString(n.TrustHash[:]),
		Server: n.Address.String(), ServerName: n.ServerName, Endpoint: n.Endpoint.String(), Prefix: netip.PrefixFrom(netip.AddrFrom16(base), 8*len(prefix)).String(),
		DNS: n.Address.String(), Domain: n.Name + ".internal", MTU: DefaultSettings().MTU}
	if n.Relay.IsValid() {
		info.Relay = n.Relay.String()
	}
	if len(rawKeys) > 0 {
		k, err := keys.Parse(rawKeys)
		if err != nil {
			return Info{}, err
		}
		info.Address = netip.AddrFrom16(dataplane.Address(prefix, k.NodePublic().Bytes)).String()
	}
	return info, nil
}

func decodeDraft(raw []byte, lim *op.Limits) (*draft.Draft, error) {
	if len(raw) > maxDraft {
		return nil, ErrDraft
	}
	if text := strings.Join(strings.Fields(string(raw)), ""); text != "" {
		if b, err := base64.StdEncoding.DecodeString(text); err == nil {
			raw = b
		}
	}
	return draft.Decode(raw, lim)
}

func Describe(rawBundle, rawDraft []byte) (string, error) {
	n, err := bundle.Parse(rawBundle)
	if err != nil {
		return "", err
	}
	lim := n.Genesis.Params.Limits
	d, err := decodeDraft(rawDraft, &lim)
	if err != nil {
		return "", err
	}
	return optext.Op(&d.Op, optext.Key), nil
}

func Sign(rawBundle, rawKeys, rawDraft []byte) ([]byte, error) {
	n, err := bundle.Parse(rawBundle)
	if err != nil {
		return nil, err
	}
	k, err := keys.Parse(rawKeys)
	if err != nil {
		return nil, err
	}
	lim := n.Genesis.Params.Limits
	d, err := decodeDraft(rawDraft, &lim)
	if err != nil {
		return nil, err
	}
	o := &d.Op
	if !bytes.Equal(o.ChainID, n.ChainID()) || o.Kind != op.KindEnroll || o.Body.Enroll.Node.ID() != k.NodePublic().ID() ||
		o.Body.Enroll.WireGuard != k.WireGuardPublic() {
		return nil, ErrForeign
	}
	if _, err := d.Sign(&k.Node, rand.Reader); err != nil {
		return nil, err
	}
	return []byte(base64.StdEncoding.EncodeToString(d.Append(nil))), nil
}

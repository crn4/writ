package mobile

import (
	"crypto/rand"
	"encoding/hex"
	"net/netip"
	"strings"

	"github.com/crn4/writ/agent/keys"
	"github.com/crn4/writ/bundle"
	"github.com/crn4/writ/dataplane"
)

func Generate() ([]byte, error) {
	k, err := keys.Generate(rand.Reader)
	if err != nil {
		return nil, err
	}
	return k.Append(nil), nil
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
	VirtualDNS  string `json:"virtual_dns"`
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
	info := Info{Network: n.Name, ChainID: n.Genesis.ChainID, Anchor: strings.Join(n.URLs(), ", "), TrustHeight: n.TrustHeight, TrustHash: hex.EncodeToString(n.TrustHash[:]),
		Server: n.Address.String(), ServerName: n.ServerName, Endpoint: n.Endpoint.String(), Prefix: netip.PrefixFrom(netip.AddrFrom16(base), 8*len(prefix)).String(),
		DNS: n.Address.String(), Domain: n.Name + ".internal", VirtualDNS: VirtualDNS(prefix).String(), MTU: DefaultSettings().MTU}
	var relays []string
	for _, r := range n.Relays() {
		relays = append(relays, r.String())
	}
	info.Relay = strings.Join(relays, ", ")
	if len(rawKeys) > 0 {
		k, err := keys.Parse(rawKeys)
		if err != nil {
			return Info{}, err
		}
		info.Address = netip.AddrFrom16(dataplane.Address(prefix, k.NodePublic().Bytes)).String()
	}
	return info, nil
}

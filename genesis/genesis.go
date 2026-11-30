package genesis

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/state"
)

var ErrInvalid = errors.New("genesis: invalid genesis file")

type Key struct {
	Alg    string `json:"alg"`
	Public string `json:"public"`
}

type Anchor struct {
	Validator string `json:"validator"`
	Freshness Key    `json:"freshness"`
	Endpoint  string `json:"endpoint,omitempty"`
}

type Genesis struct {
	ChainID    string        `json:"chain_id"`
	Time       uint64        `json:"time"`
	AppVersion uint64        `json:"app_version,omitempty"`
	Params     params.Params `json:"params"`
	RootKeys   []Key         `json:"root_keys"`
	Threshold  uint8         `json:"threshold"`
	Anchors    []Anchor      `json:"anchors"`
}

var algNames = map[string]sig.Alg{"ed25519": sig.Ed25519, "p256": sig.P256}

func AlgName(a sig.Alg) string {
	for name, alg := range algNames {
		if alg == a {
			return name
		}
	}
	return ""
}

func KeyOf(k op.PubKey) Key {
	return Key{Alg: AlgName(k.Alg), Public: hex.EncodeToString(k.Bytes)}
}

func (k Key) PubKey() (op.PubKey, error) {
	alg, ok := algNames[k.Alg]
	if !ok {
		return op.PubKey{}, ErrInvalid
	}
	raw, err := hex.DecodeString(k.Public)
	if err != nil {
		return op.PubKey{}, ErrInvalid
	}
	if _, err := sig.ParsePublicKey(alg, raw); err != nil {
		return op.PubKey{}, ErrInvalid
	}
	return op.NewPubKey(alg, raw)
}

func Parse(b []byte) (Genesis, error) {
	g := Genesis{Params: params.Default()}
	g.Params.NetworkPrefix = params.ULA{}
	g.Params.NetworkName = params.Label{}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&g); err != nil {
		return g, ErrInvalid
	}
	if _, err := d.Token(); err != io.EOF {
		return g, ErrInvalid
	}
	return g, nil
}

func (g *Genesis) State() (*state.State, error) {
	if g.Time == 0 {
		return nil, ErrInvalid
	}
	sg := &state.Genesis{ChainID: []byte(g.ChainID), AppVersion: g.AppVersion, Params: g.Params, Threshold: g.Threshold}
	for _, k := range g.RootKeys {
		p, err := k.PubKey()
		if err != nil {
			return nil, err
		}
		sg.RootKeys = append(sg.RootKeys, p)
	}
	for _, a := range g.Anchors {
		oa, err := a.Op()
		if err != nil {
			return nil, err
		}
		sg.Anchors = append(sg.Anchors, oa)
	}
	return state.New(sg)
}

func (a Anchor) Op() (op.Anchor, error) {
	var out op.Anchor
	raw, err := hex.DecodeString(a.Validator)
	if err != nil || len(raw) != len(out.Validator) {
		return out, ErrInvalid
	}
	copy(out.Validator[:], raw)
	if out.Freshness, err = a.Freshness.PubKey(); err != nil {
		return out, err
	}
	if a.Endpoint == "" {
		return out, nil
	}
	e, err := op.ParseEndpoint(a.Endpoint)
	if err != nil || e.String() != a.Endpoint {
		return out, ErrInvalid
	}
	out.HasEndpoint, out.Endpoint = true, e
	return out, nil
}

func AnchorOf(a op.Anchor) Anchor {
	out := Anchor{Validator: hex.EncodeToString(a.Validator[:]), Freshness: KeyOf(a.Freshness)}
	if a.HasEndpoint {
		out.Endpoint = a.Endpoint.String()
	}
	return out
}

func (a Anchor) Same(b Anchor) bool {
	return a.Validator == b.Validator && a.Freshness == b.Freshness
}

func Marshal(g *Genesis) ([]byte, error) {
	b, err := json.MarshalIndent(g, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

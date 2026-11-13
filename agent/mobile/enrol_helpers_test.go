package mobile

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/crn4/writ/agent/keys"
	"github.com/crn4/writ/bundle"
	"github.com/crn4/writ/draft"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/optext"
)

const maxDraft = 1 << 20

var (
	ErrForeign = errors.New("mobile: not an Enroll of these keys in this network")
	ErrDraft   = errors.New("mobile: the draft is too long")
)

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

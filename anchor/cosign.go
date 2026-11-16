package anchor

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"sync"

	"github.com/crn4/writ/draft"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

var (
	ErrCosignDraft     = errors.New("anchor: the body is not a draft of an operation of this chain's limits")
	ErrCosignNoAddress = errors.New("anchor: this anchor has no public_endpoint in node.json")
	ErrCosignChain     = errors.New("anchor: the draft is for another chain")
	ErrCosignShape     = errors.New("anchor: the draft is not a root AnchorSet that adds exactly one anchor")
	ErrCosignForeign   = errors.New("anchor: the added anchor is not this anchor: its validator or freshness key differs")
	ErrCosignEndpoint  = errors.New("anchor: the added anchor's endpoint is not this anchor's public endpoint, p2p port and node ID")
	ErrCosignRemoves   = errors.New("anchor: the draft removes this anchor")
	ErrCosignMember    = errors.New("anchor: this anchor is already in the set")
	ErrCosignNotAfter  = errors.New("anchor: the draft's NotAfter is outside the window by this anchor's clock")
)

type ownAnchor struct {
	validator op.ValidatorKey
	freshness op.PubKey
	endpoint  op.Endpoint
	addressed bool
}

func newOwnAnchor(validator []byte, freshness *sig.PrivateKey, public string, p2p string, id nodeID) (ownAnchor, error) {
	var me ownAnchor
	if len(validator) != len(me.validator) {
		return me, ErrConfig
	}
	copy(me.validator[:], validator)
	p := freshness.Public()
	pk, err := op.NewPubKey(p.Alg(), p.AppendBytes(nil))
	if err != nil {
		return me, err
	}
	me.freshness = pk
	if public == "" {
		return me, nil
	}
	ep, err := publicEndpoint(public, p2p, id)
	if err != nil {
		return me, err
	}
	me.endpoint, me.addressed = ep, true
	return me, nil
}

func publicEndpoint(public, p2p string, id nodeID) (op.Endpoint, error) {
	ap, err := netip.ParseAddrPort(public)
	if err != nil || ap.Port() == 0 || ap.Addr().Zone() != "" || ap.Addr().Is4In6() {
		return op.Endpoint{}, fmt.Errorf("%w: public_endpoint %q is not IP:PORT", ErrConfig, public)
	}
	port, err := listenPort(p2p)
	if err != nil || port == ap.Port() {
		return op.Endpoint{}, fmt.Errorf("%w: the p2p listen port of %q must be set and differ from the public endpoint's port", ErrConfig, p2p)
	}
	return op.Endpoint{Addr: addressOf(ap.Addr()), Port: ap.Port(), P2PPort: port, NodeID: id}, nil
}

func reflectOnService(reflect, service string) error {
	r, err := listenPort(reflect)
	s, err2 := listenPort(service)
	if err != nil || err2 != nil || r != s {
		return fmt.Errorf("%w: with public_endpoint, reflect %q must listen on the port of service %q: clients find the reflector at the anchor's address", ErrConfig, reflect, service)
	}
	return nil
}

func listenPort(addr string) (uint16, error) {
	u, err := url.Parse(addr)
	if err != nil || u.Port() == "" {
		return 0, ErrConfig
	}
	p, err := strconv.ParseUint(u.Port(), 10, 16)
	if err != nil || p == 0 {
		return 0, ErrConfig
	}
	return uint16(p), nil
}

func addressOf(a netip.Addr) op.Address {
	if a.Is4() {
		b := a.As4()
		out := op.Address{Size: 4}
		copy(out.Addr[:], b[:])
		return out
	}
	return op.Address{Addr: a.As16(), Size: 16}
}

func (a *App) anchorSetDraft(body []byte, me *ownAnchor) (*draft.Draft, error) {
	if a.chain == nil {
		return nil, ErrNotStarted
	}
	lim := a.s.Params().Limits
	d, err := draft.Decode(body, &lim)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCosignDraft, err)
	}
	o := &d.Op
	if !bytes.Equal(o.ChainID, a.s.ChainID()) {
		return nil, ErrCosignChain
	}
	if o.Kind != op.KindAnchorSet || !o.Author.IsRoot() || o.Body.AnchorSet.Add.Len() != 1 {
		return nil, ErrCosignShape
	}
	c := o.Body.AnchorSet.Add.Cursor()
	c.Next()
	added := c.Anchor()
	if added.Validator != me.validator || added.Freshness.Alg != me.freshness.Alg || !bytes.Equal(added.Freshness.Bytes, me.freshness.Bytes) {
		return nil, ErrCosignForeign
	}
	if !added.HasEndpoint || added.Endpoint != me.endpoint {
		return nil, ErrCosignEndpoint
	}
	for r := o.Body.AnchorSet.Remove.Cursor(); r.Next(); {
		if r.ValidatorKey() == me.validator {
			return nil, ErrCosignRemoves
		}
	}
	own := me.freshness.ID()
	for _, an := range a.s.Control().Anchors {
		if an.Validator == me.validator || a.s.Key(an.Freshness).ID == own {
			return nil, ErrCosignMember
		}
	}
	now, err := seconds(a.clock())
	if err != nil {
		return nil, err
	}
	if o.NotAfter < now || o.NotAfter-now > a.s.Params().NotAfterWindow {
		return nil, ErrCosignNotAfter
	}
	return d, nil
}

func (a *App) cosign(body []byte, me *ownAnchor, key *sig.PrivateKey, abci sync.Locker) (sig.Signature, error) {
	if !me.addressed {
		return sig.Signature{}, ErrCosignNoAddress
	}
	d, err := a.checkedAnchorSet(body, me, abci)
	if err != nil {
		return sig.Signature{}, err
	}
	return key.Sign(rand.Reader, d.Message())
}

func (a *App) checkedAnchorSet(body []byte, me *ownAnchor, abci sync.Locker) (*draft.Draft, error) {
	abci.Lock()
	defer abci.Unlock()
	return a.anchorSetDraft(body, me)
}

func (n *Node) serveAnchorSet(w http.ResponseWriter, req *http.Request) {
	body, err := io.ReadAll(io.LimitReader(req.Body, n.cfg.MaxRPCBody+1))
	if err != nil || int64(len(body)) > n.cfg.MaxRPCBody {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	s, err := n.App.cosign(body, &n.me, &n.resp.key, n.abci)
	switch {
	case err == nil:
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Write(s[:])
	case errors.Is(err, ErrCosignDraft):
		http.Error(w, err.Error(), http.StatusBadRequest)
	case errors.Is(err, ErrNotStarted):
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
	default:
		http.Error(w, err.Error(), http.StatusForbidden)
	}
}

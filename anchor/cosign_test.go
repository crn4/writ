package anchor

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crn4/writ/anchor/limit"
	"github.com/crn4/writ/draft"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
)

func (w *testNet) anchorSetDraft(chain string, author op.KeyID, notAfter uint64, remove []op.ValidatorKey, add ...op.Anchor) []byte {
	w.t.Helper()
	rm, err := op.NewValidators(remove...)
	if err != nil {
		w.t.Fatal(err)
	}
	ad, err := op.NewAnchors(add...)
	if err != nil {
		w.t.Fatal(err)
	}
	o := op.Op{ChainID: []byte(chain), Author: author, Counter: 2, NotAfter: notAfter, Kind: op.KindAnchorSet}
	o.Body.AnchorSet = op.AnchorSet{Remove: rm, Add: ad}
	lim := params.Default().Limits
	d, err := draft.New(&o, op.KeyID{}, &lim)
	if err != nil {
		w.t.Fatal(err)
	}
	return d.Append(nil)
}

func (n *newAnchor) own() ownAnchor {
	return ownAnchor{validator: validatorOf(&n.validator), freshness: pub(&n.freshness), endpoint: n.endpoint, addressed: true}
}

func TestAnchorSetCosignsOnlyItsOwnAddition(t *testing.T) {
	w := rules1Net(t, 1)
	a := w.app
	b := addressed(t, "b", testEndpoint(2, 26660))
	c := addressed(t, "c", testEndpoint(3, 26660))
	me := b.own()
	now := uint64(a.clock().Unix())
	window := a.s.Params().NotAfterWindow
	until := now + 100
	root := op.KeyID{}
	other := pub(&c.freshness).ID()
	with := func(f func(*op.Anchor)) op.Anchor {
		x := b.op()
		f(&x)
		return x
	}
	grant := func() []byte {
		o := op.Op{ChainID: []byte(chainID), Counter: 2, NotAfter: until, Kind: op.KindRevokeSubject}
		o.Body.RevokeSubject = op.RevokeSubject{Subject: other}
		lim := params.Default().Limits
		d, err := draft.New(&o, op.KeyID{}, &lim)
		if err != nil {
			t.Fatal(err)
		}
		return d.Append(nil)
	}
	for _, s := range []struct {
		name string
		body []byte
		me   *ownAnchor
		err  error
	}{
		{"its own addition", w.anchorSetDraft(chainID, root, until, nil, b.op()), nil, nil},
		{"its own addition with a removal", w.anchorSetDraft(chainID, root, until, []op.ValidatorKey{validatorOf(&w.anchors[0])}, b.op()), nil, nil},
		{"NotAfter at the window's end", w.anchorSetDraft(chainID, root, now+window, nil, b.op()), nil, nil},
		{"NotAfter now", w.anchorSetDraft(chainID, root, now, nil, b.op()), nil, nil},
		{"junk", []byte("junk"), nil, ErrCosignDraft},
		{"another chain", w.anchorSetDraft("writ-other", root, until, nil, b.op()), nil, ErrCosignChain},
		{"not an anchor set", grant(), nil, ErrCosignShape},
		{"not by the root", w.anchorSetDraft(chainID, other, until, nil, b.op()), nil, ErrCosignShape},
		{"a removal only", w.anchorSetDraft(chainID, root, until, []op.ValidatorKey{validatorOf(&w.anchors[0])}), nil, ErrCosignShape},
		{"two additions", w.anchorSetDraft(chainID, root, until, nil, b.op(), c.op()), nil, ErrCosignShape},
		{"another anchor", w.anchorSetDraft(chainID, root, until, nil, c.op()), nil, ErrCosignForeign},
		{"another validator", w.anchorSetDraft(chainID, root, until, nil, with(func(x *op.Anchor) { x.Validator = validatorOf(&c.validator) })), nil, ErrCosignForeign},
		{"another freshness key", w.anchorSetDraft(chainID, root, until, nil, with(func(x *op.Anchor) { x.Freshness = pub(&c.freshness) })), nil, ErrCosignForeign},
		{"another address", w.anchorSetDraft(chainID, root, until, nil, with(func(x *op.Anchor) { x.Endpoint.Addr.Addr[3]++ })), nil, ErrCosignEndpoint},
		{"another port", w.anchorSetDraft(chainID, root, until, nil, with(func(x *op.Anchor) { x.Endpoint.Port += 10 })), nil, ErrCosignEndpoint},
		{"another p2p port", w.anchorSetDraft(chainID, root, until, nil, with(func(x *op.Anchor) { x.Endpoint.P2PPort += 10 })), nil, ErrCosignEndpoint},
		{"another node ID", w.anchorSetDraft(chainID, root, until, nil, with(func(x *op.Anchor) { x.Endpoint.NodeID[19]++ })), nil, ErrCosignEndpoint},
		{"itself removed", w.anchorSetDraft(chainID, root, until, []op.ValidatorKey{me.validator}, b.op()), nil, ErrCosignRemoves},
		{"NotAfter past", w.anchorSetDraft(chainID, root, now-1, nil, b.op()), nil, ErrCosignNotAfter},
		{"NotAfter beyond the window", w.anchorSetDraft(chainID, root, now+window+1, nil, b.op()), nil, ErrCosignNotAfter},
		{"no public endpoint", w.anchorSetDraft(chainID, root, until, nil, b.op()), &ownAnchor{validator: me.validator, freshness: me.freshness}, ErrCosignNoAddress},
	} {
		t.Run(s.name, func(t *testing.T) {
			m := me
			if s.me != nil {
				m = *s.me
			}
			got, err := a.cosign(s.body, &m, &b.freshness, &sync.Mutex{})
			if !errors.Is(err, s.err) || s.err == nil && err != nil {
				t.Fatalf("got %v, want %v", err, s.err)
			}
			if err != nil {
				return
			}
			lim := params.Default().Limits
			d, derr := draft.Decode(s.body, &lim)
			if derr != nil {
				t.Fatal(derr)
			}
			if err := d.Add(pub(&b.freshness), &got); err != nil {
				t.Fatalf("the co-signature does not verify with the anchor's key: %v", err)
			}
		})
	}
}

func TestAnchorSetRefusedByAMember(t *testing.T) {
	w := rules1Net(t, 1)
	b := addressed(t, "b", testEndpoint(2, 26660))
	w.mustBlock(w.anchorSet(nil, []op.Anchor{b.op()}, 2, &b.freshness))
	me := b.own()
	until := uint64(w.app.clock().Unix()) + 100
	if _, err := w.app.cosign(w.anchorSetDraft(chainID, op.KeyID{}, until, nil, b.op()), &me, &b.freshness, &sync.Mutex{}); !errors.Is(err, ErrCosignMember) {
		t.Fatalf("an anchor of the set: %v", err)
	}
	f := key(t, "freshness 0")
	c := addressed(t, "c", testEndpoint(3, 26660))
	c.freshness = f
	mc := c.own()
	if _, err := w.app.cosign(w.anchorSetDraft(chainID, op.KeyID{}, until, nil, c.op()), &mc, &c.freshness, &sync.Mutex{}); !errors.Is(err, ErrCosignMember) {
		t.Fatalf("a freshness key of the set: %v", err)
	}
}

func TestAnchorSetHoldsTheAppLock(t *testing.T) {
	w := rules1Net(t, 1)
	b := addressed(t, "b", testEndpoint(2, 26660))
	me := b.own()
	body := w.anchorSetDraft(chainID, op.KeyID{}, uint64(w.app.clock().Unix())+100, nil, b.op())
	var mu sync.Mutex
	mu.Lock()
	done := make(chan error, 1)
	go func() {
		_, err := w.app.cosign(body, &me, &b.freshness, &mu)
		done <- err
	}()
	select {
	case <-done:
		t.Fatal("the co-signature read the state without the application lock")
	case <-time.After(200 * time.Millisecond):
	}
	mu.Unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestAnchorSetAnswersByOutcome(t *testing.T) {
	w := rules1Net(t, 1)
	b := addressed(t, "b", testEndpoint(2, 26660))
	resp, err := newResponder(chainID, b.freshness)
	if err != nil {
		t.Fatal(err)
	}
	n := &Node{App: w.app, resp: resp, me: b.own(), abci: &sync.Mutex{}, heavy: limit.NewRequests(4, 4, time.Second), calls: limit.NewRequests(4, 4, time.Second), boxes: &mailboxes{}, rpc: http.NotFoundHandler()}
	until := uint64(w.app.clock().Unix()) + 100
	good := w.anchorSetDraft(chainID, op.KeyID{}, until, nil, b.op())
	idle := newApp(t, t.TempDir(), nil)
	for _, s := range []struct {
		name  string
		app   *App
		body  []byte
		limit int
		code  int
	}{
		{"co-signed", w.app, good, len(good), http.StatusOK},
		{"junk", w.app, []byte("junk"), 1 << 20, http.StatusBadRequest},
		{"over the body limit", w.app, good, len(good) - 1, http.StatusBadRequest},
		{"refused", w.app, w.anchorSetDraft("writ-other", op.KeyID{}, until, nil, b.op()), 1 << 20, http.StatusForbidden},
		{"before the chain starts", idle, good, 1 << 20, http.StatusServiceUnavailable},
	} {
		n.App, n.cfg.MaxRPCBody = s.app, int64(s.limit)
		rec := httptest.NewRecorder()
		n.handler().ServeHTTP(deadlines{rec}, httptest.NewRequest(http.MethodPost, "/anchor-set", bytes.NewReader(s.body)))
		if rec.Code != s.code {
			t.Fatalf("%s: %d %q, want %d", s.name, rec.Code, rec.Body.String(), s.code)
		}
		if s.code == http.StatusOK && rec.Body.Len() != sig.SignatureSize {
			t.Fatalf("%s: the answer holds %d bytes, not one signature", s.name, rec.Body.Len())
		}
	}
}

func TestOwnAnchorFromTheConfig(t *testing.T) {
	v, f := key(t, "v"), key(t, "f")
	vk := validatorOf(&v)
	id := nodeID{1, 2, 3}
	me, err := newOwnAnchor(vk[:], &f, "203.0.113.5:443", "tcp://0.0.0.0:26656", id)
	if err != nil {
		t.Fatal(err)
	}
	want := op.Endpoint{Addr: op.Address{Addr: [16]byte{203, 0, 113, 5}, Size: 4}, Port: 443, P2PPort: 26656, NodeID: id}
	if !me.addressed || me.endpoint != want || me.validator != vk || !bytes.Equal(me.freshness.Bytes, pub(&f).Bytes) {
		t.Fatalf("own anchor %+v", me)
	}
	six, err := newOwnAnchor(vk[:], &f, "[2001:db8::7]:443", "tcp://[::]:26656", id)
	if err != nil || six.endpoint.Addr.Size != 16 || six.endpoint.Addr.Addr[15] != 7 {
		t.Fatalf("IPv6: %+v %v", six, err)
	}
	if me, err := newOwnAnchor(vk[:], &f, "", "tcp://0.0.0.0:26656", id); err != nil || me.addressed {
		t.Fatalf("without a public endpoint: %+v %v", me, err)
	}
	for _, c := range []struct{ public, p2p string }{
		{"203.0.113.5", "tcp://0.0.0.0:26656"},
		{"203.0.113.5:0", "tcp://0.0.0.0:26656"},
		{"[::ffff:203.0.113.5]:443", "tcp://0.0.0.0:26656"},
		{"[fe80::1%eth0]:443", "tcp://0.0.0.0:26656"},
		{"host.example:443", "tcp://0.0.0.0:26656"},
		{"203.0.113.5:26656", "tcp://0.0.0.0:26656"},
		{"203.0.113.5:443", "tcp://0.0.0.0"},
		{"203.0.113.5:443", "tcp://0.0.0.0:0"},
	} {
		if _, err := newOwnAnchor(vk[:], &f, c.public, c.p2p, id); !errors.Is(err, ErrConfig) {
			t.Fatalf("%q with p2p %q: %v", c.public, c.p2p, err)
		}
		nc := DefaultNodeConfig("/home")
		nc.PublicEndpoint, nc.P2P = c.public, c.p2p
		if nc.Validate() == nil {
			t.Fatalf("node.json with public_endpoint %q and p2p %q passes", c.public, c.p2p)
		}
	}
	nc := DefaultNodeConfig("/home")
	nc.PublicEndpoint = "203.0.113.5:443"
	if err := nc.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		reflect, service string
		ok               bool
	}{
		{"udp://0.0.0.0:26660", "tcp://0.0.0.0:26660", true},
		{"udp://[::]:443", "tcp://0.0.0.0:443", true},
		{"udp://0.0.0.0:26661", "tcp://0.0.0.0:26660", false},
		{"", "tcp://0.0.0.0:26660", false},
	} {
		nc := DefaultNodeConfig("/home")
		nc.PublicEndpoint, nc.Reflect, nc.Service = "203.0.113.5:443", c.reflect, c.service
		if err := nc.Validate(); (err == nil) != c.ok {
			t.Fatalf("reflect %q, service %q: %v", c.reflect, c.service, err)
		}
		nc.PublicEndpoint = ""
		if err := nc.Validate(); err != nil {
			t.Fatalf("reflect %q, service %q without public_endpoint: %v", c.reflect, c.service, err)
		}
	}
}

func TestInitJoin(t *testing.T) {
	others, ids := otherAnchors(t, 2)
	peers := []string{ids[0] + "@192.0.2.1:26656"}
	pulse := []string{"https://192.0.2.1:26660"}
	g := fourGenesis(t, others)
	g.Params.NetworkPrefix = params.ULA{0xfd, 1, 2, 3, 4, 5}
	join := Setup{Join: true, Endpoint: "203.0.113.9:26660", P2P: "tcp://0.0.0.0:26666", Peers: peers, PulsePeers: pulse}
	for _, c := range []struct {
		name  string
		setup func(s *Setup, own genesis.Anchor) genesis.Genesis
		err   error
	}{
		{"joins", nil, nil},
		{"named by the genesis", func(s *Setup, own genesis.Anchor) genesis.Genesis {
			h := g
			h.Anchors = append([]genesis.Anchor{own}, others...)
			return h
		}, ErrJoinMember},
		{"an endpoint without -join", func(s *Setup, own genesis.Anchor) genesis.Genesis {
			h := g
			h.Anchors = append([]genesis.Anchor{own}, others...)
			s.Join, s.Peers, s.PulsePeers = false, append(peers, ids[1]+"@192.0.2.2:26656"), append(pulse, "https://192.0.2.2:26660")
			return h
		}, ErrGenesisAddr},
		{"no peers", func(s *Setup, _ genesis.Anchor) genesis.Genesis { s.Peers = nil; return g }, ErrJoinPeers},
		{"no pulse peers", func(s *Setup, _ genesis.Anchor) genesis.Genesis { s.PulsePeers = nil; return g }, ErrJoinPeers},
		{"no endpoint", func(s *Setup, _ genesis.Anchor) genesis.Genesis { s.Endpoint = ""; return g }, ErrJoinAddress},
		{"a loopback endpoint", func(s *Setup, _ genesis.Anchor) genesis.Genesis { s.Endpoint = "127.0.0.1:26660"; return g }, ErrJoinAddress},
		{"an endpoint in the network", func(s *Setup, _ genesis.Anchor) genesis.Genesis { s.Endpoint = "[fd01:203:405::9]:26660"; return g }, ErrJoinAddress},
		{"an unroutable endpoint", func(s *Setup, _ genesis.Anchor) genesis.Genesis { s.Endpoint = "0.0.0.9:26660"; return g }, ErrJoinAddress},
		{"the p2p port as the service port", func(s *Setup, _ genesis.Anchor) genesis.Genesis { s.Endpoint = "203.0.113.9:26666"; return g }, ErrJoinAddress},
		{"a host name", func(s *Setup, _ genesis.Anchor) genesis.Genesis { s.Endpoint = "anchor.example:26660"; return g }, ErrJoinAddress},
		{"p2p on loopback", func(s *Setup, _ genesis.Anchor) genesis.Genesis { s.P2P = "tcp://127.0.0.1:26666"; return g }, ErrJoinAddress},
		{"a peer at the endpoint's IP", func(s *Setup, _ genesis.Anchor) genesis.Genesis {
			s.Peers = append(slices.Clone(peers), ids[1]+"@203.0.113.9:26656")
			return g
		}, ErrJoinAddress},
		{"the only peer at the endpoint's IP on other ports", func(s *Setup, _ genesis.Anchor) genesis.Genesis {
			s.Peers = []string{ids[0] + "@203.0.113.9:27000"}
			return g
		}, ErrJoinAddress},
		{"a peer at the endpoint's IPv6 address", func(s *Setup, _ genesis.Anchor) genesis.Genesis {
			s.Endpoint, s.Peers = "[2001:db8::9]:26660", append(slices.Clone(peers), ids[1]+"@[2001:db8::9]:26656")
			return g
		}, ErrJoinAddress},
		{"a peer at a neighbouring IP", func(s *Setup, _ genesis.Anchor) genesis.Genesis {
			s.Peers = append(slices.Clone(peers), ids[1]+"@203.0.113.10:26656")
			return g
		}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			home, own, id := keyedHome(t)
			s := join
			gc := g
			if c.setup != nil {
				gc = c.setup(&s, own)
			}
			done, err := Init(home, &gc, &s)
			if !errors.Is(err, c.err) || c.err == nil && err != nil {
				t.Fatalf("got %v, want %v", err, c.err)
			}
			if err != nil {
				if _, err := LoadNodeConfig(home); err == nil {
					t.Fatal("a refused init wrote node.json")
				}
				return
			}
			nc, err := LoadNodeConfig(home)
			if err != nil || nc.PublicEndpoint != join.Endpoint {
				t.Fatalf("node.json %+v %v", nc, err)
			}
			spec, err := done.Spec()
			if err != nil {
				t.Fatal(err)
			}
			want := own.Validator + ":" + strings.ToLower(own.Freshness.Public) + "@203.0.113.9:26660/26666/" + id + "@" + g.ChainID
			if spec != want {
				t.Fatalf("spec %q, want %q", spec, want)
			}
		})
	}
}

package cli

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/cli/queue"
	"github.com/crn4/writ/draft"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
)

func TestParseAnchorSpec(t *testing.T) {
	v := strings.Repeat("ab", 32)
	f := strings.Repeat("cd", 32)
	id := strings.Repeat("ef", 20)
	good := v + ":" + f + "@203.0.113.9:443/26656/" + id + "@writ-home"
	sp, err := parseAnchorSpec(good)
	if err != nil {
		t.Fatal(err)
	}
	e := sp.anchor.Endpoint
	if sp.chain != "writ-home" || !sp.anchor.HasEndpoint || e.Port != 443 || e.P2PPort != 26656 || e.NodeID[0] != 0xef || e.Addr.Size != 4 || e.Addr.Addr[0] != 203 || sp.anchor.Validator[0] != 0xab {
		t.Fatalf("parsed %+v", sp)
	}
	six, err := parseAnchorSpec(v + ":" + f + "@[2001:db8::9]:443/26656/" + id + "@c@with@at")
	if err != nil || six.chain != "c@with@at" || six.anchor.Endpoint.Addr.Size != 16 {
		t.Fatalf("IPv6 and a chain with @: %+v %v", six, err)
	}
	for _, bad := range []string{
		"",
		v + ":" + f + "@writ-home",
		v + ":" + f + "@203.0.113.9:443/26656/" + id,
		v + ":" + f + "@203.0.113.9:443/26656/" + id + "@",
		v + ":" + f + "@203.0.113.9:443/26656/" + id + "@writ home",
		v + ":" + f + "@203.0.113.9:443/26656/" + id + "@" + strings.Repeat("c", op.MaxChainID+1),
		v + ":" + f + "@203.0.113.9:443/26656/" + id + "@writ\x01",
		v + ":" + f + "@203.0.113.9:443/443/" + id + "@writ-home",
		v + ":" + f + "@203.0.113.9:0/26656/" + id + "@writ-home",
		v + ":" + f + "@anchor.example:443/26656/" + id + "@writ-home",
		v + ":" + f + "@203.0.113.9:443/26656/" + id[2:] + "@writ-home",
		v[2:] + ":" + f + "@203.0.113.9:443/26656/" + id + "@writ-home",
		v + ":" + f[2:] + "@203.0.113.9:443/26656/" + id + "@writ-home",
		v + ":" + f + "@203.0.113.9:443/26656/" + id + "," + v + ":" + f + "@writ-home",
		v + f + "@203.0.113.9:443/26656/" + id + "@writ-home",
	} {
		if _, err := parseAnchorSpec(bad); !errors.Is(err, ErrSpec) {
			t.Fatalf("%q: %v", bad, err)
		}
	}
}

type joinRig struct {
	t      *testing.T
	s      *shell
	f      *fakeChain
	p      *pulser
	mu     sync.Mutex
	events []string
	nc     op.Anchor
	ncSig  int
	spec   string
	dials  map[string]string
	impl   uint64
	intro  map[int]int
	down   map[int]bool
	set    []int
	lag    bool
	refuse atomic.Int32
	stall  atomic.Int32
	served struct {
		cosign    func(d *draft.Draft) []byte
		down      int
		height    func(l uint64) uint64
		introduce int
		signers   []int
		skew      uint64
		rules     string
	}
}

const (
	ncAddr   = "203.0.113.9:443"
	ncP2P    = 26656
	rigStart = genesisTime + 30
)

func (r *joinRig) note(s string) {
	r.mu.Lock()
	r.events = append(r.events, s)
	r.mu.Unlock()
}

func (r *joinRig) seen() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.events)
}

func rootEnvelope(t *testing.T, s *shell, l *ledger.Ledger, o *op.Op, cosigners ...*sig.PrivateKey) []byte {
	t.Helper()
	k, err := s.e.private("root-key")
	if err != nil {
		t.Fatal(err)
	}
	o.ChainID = l.State().ChainID()
	o.Counter = s.e.last(l.State(), op.KeyID{}) + 1
	lim := l.State().Params().Limits
	d, err := draft.New(o, op.KeyID{}, &lim)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SignRoot(&k, 0, 1, rand.Reader); err != nil {
		t.Fatal(err)
	}
	for _, c := range cosigners {
		if _, err := d.Sign(c, rand.Reader); err != nil {
			t.Fatal(err)
		}
	}
	tx, err := d.AppendEnvelope(nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	return tx
}

func (r *joinRig) ledger() *ledger.Ledger {
	r.t.Helper()
	l, err := ledger.OpenTrackedFor(r.s.e.Config.Chain(), fold.Ed25519P256{}, r.impl)
	if err != nil {
		r.t.Fatal(err)
	}
	return l
}

func (r *joinRig) apply(at uint64, txs ...[]byte) {
	r.t.Helper()
	l := r.ledger()
	if err := l.ApplyAt(l.Height()+1, txs, at); err != nil {
		r.t.Fatal(err)
	}
}

func newJoinRig(t *testing.T, rules uint64) *joinRig {
	t.Helper()
	s := newShell(t, "nc", "nc-validator", "other", "a1", "a2", "a3")
	r := &joinRig{t: t, s: s, dials: map[string]string{}, impl: fold.Rules, intro: map[int]int{}, down: map[int]bool{}, set: []int{0}}
	r.p = newPulser(t, s, []string{"anchor", "nc", "other", "a1", "a2", "a3"})
	r.f = s.asChain(t, chainJSON(nowhere))
	if rules > 0 {
		l := r.ledger()
		up := op.Op{NotAfter: genesisTime + params.Day, Kind: op.KindUpgrade, Body: op.Body{Upgrade: op.Upgrade{Version: 1, At: genesisTime + 20}}}
		tx := rootEnvelope(t, s, l, &up)
		r.apply(genesisTime+10, tx)
		r.apply(rigStart)
		if v := r.ledger().State().Version(rigStart); v != 1 {
			t.Fatalf("rules %d", v)
		}
	} else {
		r.apply(rigStart)
	}
	vk, err := s.e.public("nc-validator")
	if err != nil {
		t.Fatal(err)
	}
	fk, err := s.e.public("nc")
	if err != nil {
		t.Fatal(err)
	}
	r.nc = op.Anchor{Validator: op.ValidatorKey(vk.Bytes), Freshness: fk, HasEndpoint: true,
		Endpoint: op.Endpoint{Addr: op.Address{Addr: [16]byte{203, 0, 113, 9}, Size: 4}, Port: 443, P2PPort: ncP2P, NodeID: [20]byte{0xee, 1}}}
	r.ncSig = 1
	r.spec = fmt.Sprintf("%x:%x@%s/%d/%x@%s", r.nc.Validator[:], fk.Bytes, ncAddr, ncP2P, r.nc.Endpoint.NodeID[:], r.ledger().State().ChainID())
	r.served.cosign = func(d *draft.Draft) []byte {
		s, err := r.p.keys[1].Sign(rand.Reader, d.Message())
		if err != nil {
			t.Fatal(err)
		}
		return s[:]
	}
	r.served.height = func(l uint64) uint64 { return l }
	r.served.introduce = http.StatusOK
	r.served.signers = []int{0, 1}
	r.served.rules = "writ-anchor/1 rules 1"
	anchorURL := r.p.start(0, r.anchorHandler(0))
	writeChain(t, s, chainJSON(anchorURL))
	r.dials[ncAddr] = strings.TrimPrefix(r.p.start(r.ncSig, http.HandlerFunc(r.serveNewcomer)), "https://")
	s.e.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == ncAddr && r.refuse.Add(-1) >= 0 {
			addr = "127.0.0.1:1"
		} else if addr == ncAddr && r.stall.Add(-1) >= 0 {
			return nil, stalled{}
		} else if to, ok := r.dials[addr]; ok {
			addr = to
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	return r
}

type stalled struct{}

func (stalled) Error() string   { return "i/o timeout" }
func (stalled) Timeout() bool   { return true }
func (stalled) Temporary() bool { return true }

func (r *joinRig) anchorHandler(i int) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { r.serveAnchor(i, w, req) })
}

func (r *joinRig) serveAnchor(i int, w http.ResponseWriter, req *http.Request) {
	if !txCallAsGet(req) {
		http.Error(w, "not a JSON-RPC call", http.StatusBadRequest)
		return
	}
	switch req.URL.Path {
	case "/introduce":
		r.note("introduce")
		if r.lag {
			r.f.mu.Lock()
			r.f.blank = 1
			r.f.mu.Unlock()
		}
		code := r.served.introduce
		if c, ok := r.intro[i]; ok {
			code = c
		}
		w.WriteHeader(code)
	case "/fresh":
		body, err := io.ReadAll(io.LimitReader(req.Body, 1<<10))
		if err != nil || r.down[i] {
			http.Error(w, "no pulse", http.StatusServiceUnavailable)
			return
		}
		_, nonce, err := fresh.DecodeAnyRequest(body)
		if err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		l := r.ledger()
		a := fresh.Answer{Anchor: r.p.ids[i].Anchor, Pulse: r.p.pulseOf(l.Height(), l.Time(), r.set...), Clock: l.Time()}
		dg := a.Pulse.Digest()
		if a.Sig, err = r.p.keys[i].Sign(rand.Reader, fresh.AppendAnswerMessage(nil, r.p.chain, &nonce, &dg, a.Clock)); err != nil {
			http.Error(w, "sign", http.StatusInternalServerError)
			return
		}
		w.Write(a.Append(nil))
	case "/broadcast_tx_commit":
		tx, err := hex.DecodeString(strings.TrimPrefix(req.URL.Query().Get("tx"), "0x"))
		if err != nil {
			http.Error(w, "bad tx", http.StatusBadRequest)
			return
		}
		r.note("broadcast")
		r.f.add(tx)
		fmt.Fprintf(w, `{"result":{"check_tx":{"code":0},"tx_result":{"code":0},"height":"%d"}}`, r.ledger().Height()+1)
	default:
		http.NotFound(w, req)
	}
}

func (r *joinRig) serveNewcomer(w http.ResponseWriter, req *http.Request) {
	body, err := io.ReadAll(io.LimitReader(req.Body, 1<<16))
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	switch req.URL.Path {
	case "/abci_info":
		if r.served.rules == "" {
			http.NotFound(w, req)
			return
		}
		fmt.Fprintf(w, `{"result":{"response":{"version":%q,"app_version":"0"}}}`, r.served.rules)
	case "/anchor-set":
		r.note("anchor-set")
		if r.served.down > 0 {
			r.served.down--
			http.Error(w, "anchor: not started", http.StatusServiceUnavailable)
			return
		}
		lim := params.Default().Limits
		d, err := draft.Decode(body, &lim)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if b := r.served.cosign(d); b != nil {
			w.Write(b)
			return
		}
		http.Error(w, "anchor: the draft removes this anchor", http.StatusForbidden)
	case "/fresh":
		r.note("fresh")
		_, nonce, err := fresh.DecodeAnyRequest(body)
		if err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		l := r.ledger()
		a := fresh.Answer{Anchor: r.p.ids[r.ncSig].Anchor, Pulse: r.p.pulseOf(r.served.height(l.Height()), l.Time(), r.served.signers...), Clock: l.Time() + r.served.skew}
		dg := a.Pulse.Digest()
		if a.Sig, err = r.p.keys[r.ncSig].Sign(rand.Reader, fresh.AppendAnswerMessage(nil, r.p.chain, &nonce, &dg, a.Clock)); err != nil {
			http.Error(w, "sign", http.StatusInternalServerError)
			return
		}
		w.Write(a.Append(nil))
	default:
		http.NotFound(w, req)
	}
}

func (r *joinRig) behind() {
	r.t.Helper()
	h := r.ledger().Height()
	r.lag = true
	r.served.height = func(uint64) uint64 { return h }
}

func (r *joinRig) add(extra ...string) (string, error) {
	return r.s.exec(strings.Join(append([]string{"anchor", "add", r.spec, "-key", "root-key"}, extra...), " "))
}

func TestAnchorAddCoSignsIntroducesWaitsAndSubmits(t *testing.T) {
	r := newJoinRig(t, 1)
	out, err := r.add()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if got := r.seen(); len(got) < 4 || got[0] != "anchor-set" || got[1] != "introduce" || got[2] != "fresh" || got[len(got)-1] != "broadcast" || slices.Index(got, "broadcast") != len(got)-1 {
		t.Fatalf("steps %q", got)
	}
	if !strings.Contains(out, "added in block") || !strings.Contains(out, "203.0.113.9:443 p2p 26656") {
		t.Fatalf("output:\n%s", out)
	}
	s := r.ledger().State()
	as := s.Control().Anchors
	if len(as) != 2 || as[1].Validator != r.nc.Validator || as[1].Endpoint != r.nc.Endpoint || as[1].Since != rigStart+1 {
		t.Fatalf("anchors %+v", as)
	}
	c, err := r.s.e.chainConfig()
	if err != nil || slices.Contains(c.RPC, "https://"+ncAddr) || c.TrustHeight != 1 {
		t.Fatalf("chain.json rpc %q, trust %d: %v", c.RPC, c.TrustHeight, err)
	}
	r.s.run("chain sync")
	if got := rosterURLs(r.ledger().State(), r.f.links[len(r.f.links)-1].RPC); !slices.Contains(got, "https://"+ncAddr) {
		t.Fatalf("the added anchor is not followed: %q", got)
	}
	list := r.s.run("anchor list")
	if !strings.Contains(list, fmt.Sprintf("@%s/%d/%x", ncAddr, ncP2P, r.nc.Endpoint.NodeID[:])) || !strings.Contains(list, "mature from") || !strings.Contains(list, "address from chain.json") {
		t.Fatalf("list:\n%s", list)
	}
}

func TestAnchorAddWaitsForTheNewcomerToStart(t *testing.T) {
	r := newJoinRig(t, 1)
	r.served.down = 2
	out, err := r.add()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out, "to start") || !strings.Contains(out, "added in block") {
		t.Fatalf("output:\n%s", out)
	}
	if got := r.seen(); len(got) < 3 || got[0] != "anchor-set" || got[1] != "anchor-set" || got[2] != "anchor-set" {
		t.Fatalf("steps %q", got)
	}
}

func TestAnchorAddRetriesWhileTheNewcomerIsNotUp(t *testing.T) {
	for _, c := range []struct {
		name    string
		setup   func(r *joinRig)
		pending bool
	}{
		{"the connection refused", func(r *joinRig) { r.refuse.Store(2) }, false},
		{"the connection timing out", func(r *joinRig) { r.stall.Store(2) }, false},
		{"503 while it starts", func(r *joinRig) { r.served.down = 2 }, false},
		{"a pending Upgrade and a newcomer that starts later", func(r *joinRig) { r.refuse.Store(2) }, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newJoinRig(t, 1)
			if c.pending {
				r.impl = 2
				r.served.rules = "writ-anchor/2 rules 2"
				r.pendingUpgrade()
			}
			c.setup(r)
			out, err := r.add("-wait", "30s")
			if err != nil || !strings.Contains(out, "to start") || !strings.Contains(out, "added in block") {
				t.Fatalf("%v\n%s", err, out)
			}
		})
	}
}

func TestAnchorAddWaitIsOneDeadline(t *testing.T) {
	r := newJoinRig(t, 1)
	r.refuse.Store(2)
	r.behind()
	start := time.Now()
	out, err := r.add("-wait", "3s")
	if took := time.Since(start); err == nil || !strings.Contains(err.Error(), "the chain at") || !strings.Contains(out, "to start") || took < 2500*time.Millisecond || took > 4500*time.Millisecond {
		t.Fatalf("took %s: %v\n%s", took, err, out)
	}
}

func TestNotUp(t *testing.T) {
	sys := func(e syscall.Errno) error {
		return &url.Error{Op: "Post", URL: "https://x", Err: &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", e)}}
	}
	for _, c := range []struct {
		name string
		err  error
		want bool
	}{
		{"refused", sys(syscall.ECONNREFUSED), true},
		{"reset", sys(syscall.ECONNRESET), true},
		{"host unreachable", sys(syscall.EHOSTUNREACH), true},
		{"network unreachable", sys(syscall.ENETUNREACH), true},
		{"timeout", &url.Error{Op: "Post", URL: "https://x", Err: stalled{}}, true},
		{"503", &httpStatus{code: http.StatusServiceUnavailable}, true},
		{"400", &httpStatus{code: http.StatusBadRequest}, false},
		{"403", &httpStatus{code: http.StatusForbidden}, false},
		{"404", &httpStatus{code: http.StatusNotFound}, false},
		{"tls", &url.Error{Op: "Post", URL: "https://x", Err: errors.New("tls: bad certificate")}, false},
		{"eof", io.EOF, false},
	} {
		if got := notUp(c.err); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

func TestAnchorAddStopsWaitingForTheNewcomer(t *testing.T) {
	for _, c := range []struct {
		name  string
		setup func(r *joinRig)
		wait  string
		want  string
		asks  int
	}{
		{"a refusal ends it at once", func(r *joinRig) { r.served.cosign = func(*draft.Draft) []byte { return nil } }, "1m", "removes this anchor", 1},
		{"a newcomer that never starts ends it at the wait", func(r *joinRig) { r.served.down = 1 << 20 }, "2s", "not started", 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newJoinRig(t, 1)
			c.setup(r)
			type result struct {
				out string
				err error
			}
			done := make(chan result, 1)
			start := time.Now()
			go func() {
				out, err := r.add("-wait", c.wait)
				done <- result{out, err}
			}()
			select {
			case res := <-done:
				if res.err == nil || !strings.Contains(res.err.Error()+res.out, c.want) {
					t.Fatalf("%v\n%s", res.err, res.out)
				}
			case <-time.After(20 * time.Second):
				t.Fatalf("still waiting after %s", time.Since(start))
			}
			if took := time.Since(start); took > 10*time.Second {
				t.Fatalf("took %s", took)
			}
			if n := strings.Count(strings.Join(r.seen(), " "), "anchor-set"); c.asks > 0 && n != c.asks {
				t.Fatalf("asked the newcomer %d times", n)
			}
		})
	}
}

func TestAnchorAddWithAPendingUpgradeTheNewcomerImplements(t *testing.T) {
	r := newJoinRig(t, 1)
	r.pendingUpgrade()
	r.served.rules = "writ-anchor/1 rules 2"
	out, err := r.add()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if n := len(r.ledger().State().Control().Anchors); n != 2 {
		t.Fatalf("%d anchors", n)
	}
	c, err := r.s.e.chainConfig()
	if err != nil || len(c.RPC) != 1 {
		t.Fatalf("rpc of chain.json changed: %q %v", c.RPC, err)
	}
}

func TestAnchorAddRefuses(t *testing.T) {
	for _, c := range []struct {
		name       string
		rules      uint64
		setup      func(r *joinRig)
		args       []string
		want       string
		contact    bool
		cosignOnly bool
	}{
		{name: "rules 0", rules: 0, want: "needs rules 1"},
		{name: "another chain", rules: 1, setup: func(r *joinRig) { r.spec = strings.TrimSuffix(r.spec, "writ") + "other" }, want: "is for chain"},
		{name: "a validator already in the set", rules: 1, setup: func(r *joinRig) {
			l := r.ledger()
			v := l.State().Control().Anchors[0].Validator
			r.spec = fmt.Sprintf("%x", v[:]) + r.spec[64:]
		}, want: "already an anchor"},
		{name: "a reserved address", rules: 1, setup: func(r *joinRig) { r.spec = strings.Replace(r.spec, ncAddr, "127.0.0.1:443", 1) }, want: "reserved"},
		{name: "the IP of an anchor of the set", rules: 1, setup: func(r *joinRig) {
			r.grow(1)
			r.dials["203.0.113.11:444"] = "127.0.0.1:1"
			r.spec = strings.Replace(r.spec, fmt.Sprintf("%s/%d/", ncAddr, ncP2P), "203.0.113.11:444/26657/", 1)
		}, want: "already has the IP address or the node ID"},
		{name: "an rpc anchor at the IP while an anchor has no address", rules: 1, setup: func(r *joinRig) {
			c, err := r.s.e.chainConfig()
			if err != nil {
				r.t.Fatal(err)
			}
			r.dials["203.0.113.9:27000"] = strings.TrimPrefix(nowhere, "https://")
			writeChain(r.t, r.s, chainJSON(append(c.RPC, "https://203.0.113.9:27000")...))
		}, want: "one anchor per IP"},
		{name: "the node ID of an anchor of the set", rules: 1, setup: func(r *joinRig) {
			r.grow(1)
			r.spec = strings.Replace(r.spec, fmt.Sprintf("%x", r.nc.Endpoint.NodeID[:]), fmt.Sprintf("%x", [20]byte{0xa0, 1}), 1)
		}, want: "already has the IP address or the node ID"},
		{name: "not enough root keys", rules: 1, args: []string{"-key", "other"}, want: "not a root key"},
		{name: "a root key twice", rules: 1, args: []string{"-key", "root-key,root-key"}, want: "twice"},
		{name: "root drafts queued", rules: 1, setup: func(r *joinRig) {
			r.s.run("op root-keys -as root -keys root-key -threshold 1")
		}, want: "one change at a time"},
		{name: "a signed Revoke queued", rules: 1, setup: func(r *joinRig) { r.queueRevoke()() }, want: "send it first with writ chain submit"},
		{name: "a signed Revoke queued while the newcomer co-signs", rules: 1, setup: func(r *joinRig) {
			show := r.queueRevoke()
			good := r.served.cosign
			var once sync.Once
			r.served.cosign = func(d *draft.Draft) []byte {
				once.Do(show)
				return good(d)
			}
		}, want: "send it first with writ chain submit", contact: true},
		{name: "the newcomer not answering", rules: 1, setup: func(r *joinRig) { r.dials[ncAddr] = "127.0.0.1:1" }, args: []string{"-wait", "2s"}, want: "did not co-sign", contact: true},
		{name: "the newcomer not started within the wait", rules: 1, setup: func(r *joinRig) { r.served.down = 1 << 20 }, args: []string{"-wait", "2s"}, want: "not started", contact: true},
		{name: "the newcomer refusing", rules: 1, setup: func(r *joinRig) { r.served.cosign = func(*draft.Draft) []byte { return nil } }, want: "removes this anchor", contact: true},
		{name: "a wrong pin", rules: 1, setup: func(r *joinRig) {
			r.dials[ncAddr] = strings.TrimPrefix(r.p.start(2, http.HandlerFunc(r.serveNewcomer)), "https://")
		}, want: "did not co-sign", contact: true},
		{name: "a signature by another key", rules: 1, setup: func(r *joinRig) {
			r.served.cosign = func(d *draft.Draft) []byte {
				s, _ := r.p.keys[2].Sign(rand.Reader, d.Message())
				return s[:]
			}
		}, want: "co-signature", contact: true},
		{name: "more than a signature", rules: 1, setup: func(r *joinRig) {
			good := r.served.cosign
			r.served.cosign = func(d *draft.Draft) []byte { return append(good(d), 0) }
		}, want: "not a signature", contact: true},
		{name: "an introduction refused", rules: 1, setup: func(r *joinRig) { r.served.introduce = http.StatusForbidden }, want: "did not take the introduction", contact: true},
		{name: "the newcomer behind the head", rules: 1, setup: func(r *joinRig) { r.behind() }, args: []string{"-wait", "1s"}, want: "the chain at", contact: true},
		{name: "a pulse not signed by the set", rules: 1, setup: func(r *joinRig) { r.served.signers = []int{2, 1} }, args: []string{"-wait", "1s"}, want: "not signed by more than 2/3", contact: true},
		{name: "the newcomer's clock off", rules: 1, setup: func(r *joinRig) { r.served.skew = fresh.DefaultLag + 1 }, args: []string{"-wait", "1s"}, want: "off the pulse time", contact: true},
		{name: "a pulse without the newcomer's signature", rules: 1, setup: func(r *joinRig) { r.served.signers = []int{0} }, args: []string{"-wait", "1s"}, want: "no signature of its own", contact: true},
		{name: "a pending Upgrade the newcomer does not implement", rules: 1, setup: func(r *joinRig) { r.pendingUpgrade() }, want: "implements rules up to 1", contact: true, cosignOnly: true},
		{name: "a pending Upgrade and a newcomer without abci_info", rules: 1, setup: func(r *joinRig) {
			r.pendingUpgrade()
			r.served.rules = ""
		}, want: "does not report its rules", contact: true, cosignOnly: true},
		{name: "the newcomer's pulse by another key", rules: 1, setup: func(r *joinRig) { r.ncSig = 2 }, args: []string{"-wait", "1s"}, want: "not signed by the key of the spec", contact: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newJoinRig(t, c.rules)
			if c.setup != nil {
				c.setup(r)
			}
			before := len(r.ledger().State().Control().Anchors)
			args := c.args
			if !slices.Contains(args, "-wait") {
				args = append(args, "-wait", "5s")
			}
			out, err := r.s.exec(strings.Join(append([]string{"anchor", "add", r.spec, "-key", "root-key"}, args...), " "))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want %q\n%s", err, c.want, out)
			}
			if got := r.seen(); slices.Contains(got, "broadcast") || !c.contact && len(got) > 0 || c.cosignOnly && !slices.Equal(got, []string{"anchor-set"}) {
				t.Fatalf("steps %q", got)
			}
			if n := len(r.ledger().State().Control().Anchors); n != before {
				t.Fatalf("%d anchors, %d before", n, before)
			}
		})
	}
}

func (r *joinRig) addDirect(b op.Anchor, key string, at uint64) {
	r.t.Helper()
	k, err := r.s.e.private(key)
	if err != nil {
		r.t.Fatal(err)
	}
	ad, err := op.NewAnchors(b)
	if err != nil {
		r.t.Fatal(err)
	}
	o := op.Op{NotAfter: at + params.Day, Kind: op.KindAnchorSet, Body: op.Body{AnchorSet: op.AnchorSet{Add: ad}}}
	before := len(r.ledger().State().Control().Anchors)
	r.apply(at, rootEnvelope(r.t, r.s, r.ledger(), &o, &k))
	if n := len(r.ledger().State().Control().Anchors); n != before+1 {
		r.t.Fatalf("%d anchors", n)
	}
}

func (r *joinRig) queueRevoke() func() {
	r.t.Helper()
	ref := r.s.op("grant -as root -subject other -label other -caps grant:t1 -limit 1 -term 1d", "root-key", "other")
	q := r.s.e.queue()
	l := r.ledger()
	lim := l.State().Params().Limits
	name := strings.TrimPrefix(ref, "root:")
	d, err := q.Get(op.KeyID{}, name, &lim)
	if err != nil {
		r.t.Fatal(err)
	}
	tx, err := d.AppendEnvelope(nil, 1)
	if err != nil {
		r.t.Fatal(err)
	}
	r.apply(l.Time()+1, tx)
	if err := q.Done(op.KeyID{}, name); err != nil {
		r.t.Fatal(err)
	}
	r.s.op("revoke-subject -as root -subject other", "root-key")
	revokes, err := filepath.Glob(filepath.Join(r.s.e.Config.Queue(), "root", "revoke-*"))
	if err != nil || len(revokes) != 1 {
		r.t.Fatalf("queued Revokes %q: %v", revokes, err)
	}
	aside := filepath.Join(r.t.TempDir(), "revoke")
	if err := os.Rename(revokes[0], aside); err != nil {
		r.t.Fatal(err)
	}
	return func() {
		if err := os.Rename(aside, revokes[0]); err != nil {
			r.t.Error(err)
		}
	}
}

func (r *joinRig) grow(n int) {
	r.t.Helper()
	for i := 1; i <= n; i++ {
		name := fmt.Sprintf("a%d", i)
		fk, err := r.s.e.public(name)
		if err != nil {
			r.t.Fatal(err)
		}
		at := fmt.Sprintf("203.0.113.%d:443", 10+i)
		a := op.Anchor{Validator: op.ValidatorKey{0xa0, byte(i)}, Freshness: fk, HasEndpoint: true,
			Endpoint: op.Endpoint{Addr: op.Address{Addr: [16]byte{203, 0, 113, byte(10 + i)}, Size: 4}, Port: 443, P2PPort: ncP2P, NodeID: [20]byte{0xa0, byte(i)}}}
		r.addDirect(a, name, rigStart+uint64(i))
		r.dials[at] = strings.TrimPrefix(r.p.start(2+i, r.anchorHandler(2+i)), "https://")
		r.set = append(r.set, 2+i)
	}
	r.served.signers = append(slices.Clone(r.set), 1)
}

func (r *joinRig) pendingUpgrade() {
	r.t.Helper()
	r.impl, r.s.e.Implements = 2, 2
	up := op.Op{NotAfter: rigStart + params.Day, Kind: op.KindUpgrade, Body: op.Body{Upgrade: op.Upgrade{Version: 2, At: rigStart + params.Day}}}
	r.apply(rigStart+1, rootEnvelope(r.t, r.s, r.ledger(), &up))
}

func TestAnchorAddIntroducesToMoreThanTwoThirds(t *testing.T) {
	for _, c := range []struct {
		name  string
		setup func(r *joinRig)
		want  string
	}{
		{"one of four not answering", func(r *joinRig) { r.dials["203.0.113.13:443"] = "127.0.0.1:1" }, ""},
		{"one of four refusing", func(r *joinRig) { r.intro[5] = http.StatusForbidden }, ""},
		{"two of four refusing", func(r *joinRig) { r.intro[4], r.intro[5] = http.StatusForbidden, http.StatusForbidden }, "did not take the introduction"},
		{"a forged certificate is not counted", func(r *joinRig) {
			r.intro[4] = http.StatusForbidden
			srv := httptest.NewUnstartedServer(r.anchorHandler(5))
			cert, err := anchortls.New(&r.p.keys[2], r.p.ids[5].Anchor, r.p.chain, time.Now(), time.Now().Add(time.Hour), rand.Reader)
			if err != nil {
				r.t.Fatal(err)
			}
			srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}
			srv.StartTLS()
			r.t.Cleanup(srv.Close)
			r.dials["203.0.113.13:443"] = strings.TrimPrefix(srv.URL, "https://")
		}, "did not take the introduction"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newJoinRig(t, 1)
			r.grow(3)
			c.setup(r)
			out, err := r.add()
			switch {
			case c.want == "" && err != nil:
				t.Fatalf("%v\n%s", err, out)
			case c.want == "" && (!strings.Contains(out, "added in block") || !strings.Contains(out, "did not take the introduction")):
				t.Fatalf("output:\n%s", out)
			case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
				t.Fatalf("got %v, want %q\n%s", err, c.want, out)
			case c.want != "" && slices.Contains(r.seen(), "broadcast"):
				t.Fatal("sent")
			}
		})
	}
}

func TestAnchorRemoveNeedsALiveQuorumAfter(t *testing.T) {
	r := newJoinRig(t, 1)
	r.addDirect(r.nc, "nc", rigStart+1)
	r.grow(1)
	r.set = []int{0, 1, 3}
	r.down[3] = true
	cmd := fmt.Sprintf("anchor remove %x -key root-key", r.nc.Validator[:])
	if out, err := r.s.exec(cmd); err == nil || !strings.Contains(err.Error(), "give no fresh pulse") || !strings.Contains(err.Error(), "a001") {
		t.Fatalf("removing a live anchor while another is down: %v\n%s", err, out)
	}
	if slices.Contains(r.seen(), "broadcast") {
		t.Fatal("sent")
	}
	r.down[3] = false
	if out, err := r.s.exec(cmd); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

func TestRPCAtTheNewAnchorsIP(t *testing.T) {
	v4 := op.Endpoint{Addr: op.Address{Addr: [16]byte{203, 0, 113, 9}, Size: 4}, Port: 443, P2PPort: 26656, NodeID: [20]byte{1}}
	v6 := op.Endpoint{Addr: op.Address{Addr: [16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 9}, Size: 16}, Port: 443, P2PPort: 26656, NodeID: [20]byte{2}}
	for _, c := range []struct {
		name        string
		rpc         []string
		addressless bool
		e           *op.Endpoint
		refused     bool
	}{
		{"an rpc anchor at the IP", []string{"https://198.51.100.1:26658", "https://203.0.113.9:26658"}, true, &v4, true},
		{"an rpc anchor at the IP written IPv4-mapped", []string{"https://[::ffff:203.0.113.9]:26658"}, true, &v4, true},
		{"an rpc anchor at the IPv6 address", []string{"https://[2001:db8::9]:26658"}, true, &v6, true},
		{"rpc at other IPs", []string{"https://203.0.113.10:443", "https://[2001:db8::9]:443"}, true, &v4, false},
		{"a host name", []string{"https://anchor.example:443"}, true, &v4, false},
		{"every anchor of the set with an address", []string{"https://203.0.113.9:26658"}, false, &v4, false},
		{"no rpc", nil, true, &v4, false},
	} {
		if err := rpcAtIP(c.rpc, c.addressless, c.e); (err != nil) != c.refused {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestChainShowPrintsAnchorsAsSpecs(t *testing.T) {
	r := newJoinRig(t, 1)
	r.addDirect(r.nc, "nc", rigStart+1)
	out := r.s.run("chain show")
	s := r.ledger().State()
	first := s.Control().Anchors[0]
	genesisLine := fmt.Sprintf("\nanchor %x:%x freshness ", first.Validator[:], s.Key(first.Freshness).Raw())
	line := fmt.Sprintf("\nanchor %x:%x@%s/%d/%x freshness nc\n", r.nc.Validator[:], r.nc.Freshness.Bytes, ncAddr, ncP2P, r.nc.Endpoint.NodeID[:])
	if !strings.Contains("\n"+out, genesisLine) || !strings.Contains("\n"+out, line) {
		t.Fatalf("chain show:\n%s", out)
	}
	spec, _, _ := strings.Cut(strings.TrimPrefix(line, "\nanchor "), " ")
	if as, err := anchorList(spec); err != nil || len(as) != 1 || as[0].Validator != r.nc.Validator || as[0].Freshness.ID() != r.nc.Freshness.ID() || as[0].Endpoint != r.nc.Endpoint {
		t.Fatalf("the printed anchor %q does not read back: %v %+v", spec, err, as)
	}
}

func TestAnchorRemove(t *testing.T) {
	r := newJoinRig(t, 1)
	r.addDirect(r.nc, "nc", rigStart+1)
	r.set = []int{0, 1}
	l := r.ledger()
	first := l.State().Control().Anchors[0].Validator
	out, err := r.s.exec(fmt.Sprintf("anchor remove %x -key root-key", first[:]))
	if err == nil || !strings.Contains(err.Error(), "no mature anchor") {
		t.Fatalf("removing the only mature anchor: %v\n%s", err, out)
	}
	if slices.Contains(r.seen(), "broadcast") {
		t.Fatal("sent")
	}
	other := r.nc
	other.Endpoint.Port = ncP2P
	other.Endpoint.P2PPort = 443
	if err := r.s.e.addProblem(r.ledger().State(), rigStart+2, &anchorSpec{chain: string(l.State().ChainID()), anchor: other}); err == nil || !strings.Contains(err.Error(), "already an anchor") {
		t.Fatalf("a second spec with the same validator: %v", err)
	}
	other.Validator[0]++
	if err := r.s.e.addProblem(r.ledger().State(), rigStart+2, &anchorSpec{chain: string(l.State().ChainID()), anchor: other}); err == nil || !strings.Contains(err.Error(), "freshness key") {
		t.Fatalf("the freshness key of an anchor: %v", err)
	}
	pk, err := r.s.e.public("other")
	if err != nil {
		t.Fatal(err)
	}
	other.Freshness = pk
	if err := r.s.e.addProblem(r.ledger().State(), rigStart+2, &anchorSpec{chain: string(l.State().ChainID()), anchor: other}); err == nil || !strings.Contains(err.Error(), "the IP address or the node ID") {
		t.Fatalf("an endpoint clash: %v", err)
	}
	r.down[0] = true
	if out, err := r.s.exec(fmt.Sprintf("anchor remove %x -key root-key", r.nc.Validator[:])); err == nil || !strings.Contains(err.Error(), "give no fresh pulse") {
		t.Fatalf("removing with the remaining anchor silent: %v\n%s", err, out)
	}
	r.down[0] = false
	out, err = r.s.exec(fmt.Sprintf("anchor remove %x -key root-key", r.nc.Validator[:]))
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out, "removed in block") || !slices.Contains(r.seen(), "broadcast") {
		t.Fatalf("output:\n%s\nsteps %q", out, r.seen())
	}
	if n := len(r.ledger().State().Control().Anchors); n != 1 {
		t.Fatalf("%d anchors", n)
	}
	if _, err := r.s.exec("anchor remove " + strings.Repeat("00", 32) + " -key root-key"); err == nil || !strings.Contains(err.Error(), "not an anchor") {
		t.Fatalf("a stranger: %v", err)
	}
}

func TestOpAnchorSetAddUnderRules1OnADevChain(t *testing.T) {
	s := newShell(t, "nc")
	l := s.devToRules(1)
	v := l.State().Control().Anchors[0].Validator
	if _, err := s.exec(fmt.Sprintf("op anchor-set -as root -add nc@%x", v[:])); err == nil || !strings.Contains(err.Error(), "carries its address") {
		t.Fatalf("op anchor-set -add under rules 1: %v", err)
	}
	if out, err := s.exec(fmt.Sprintf("op anchor-set -as root -remove %x", v[:])); err != nil {
		t.Fatalf("op anchor-set -remove on a dev chain: %v\n%s", err, out)
	}
}

func TestAnchorSetOnAChainOnlyThroughAnchorCommands(t *testing.T) {
	r := newJoinRig(t, 1)
	r.addDirect(r.nc, "nc", rigStart+1)
	r.grow(1)
	r.set = []int{0, 1, 3}
	r.down[3] = true
	cmd := fmt.Sprintf("op anchor-set -as root -remove %x", r.nc.Validator[:])
	if _, err := r.s.exec(cmd); !errors.Is(err, errAnchorSetChain) {
		t.Fatalf("%s on a chain: %v", cmd, err)
	}
	l := r.ledger()
	rm, err := op.NewValidators(r.nc.Validator)
	if err != nil {
		t.Fatal(err)
	}
	o := op.Op{ChainID: l.State().ChainID(), Counter: r.s.e.last(l.State(), op.KeyID{}) + 1, NotAfter: rigStart + params.Day, Kind: op.KindAnchorSet, Body: op.Body{AnchorSet: op.AnchorSet{Remove: rm}}}
	lim := l.State().Params().Limits
	d, err := draft.New(&o, op.KeyID{}, &lim)
	if err != nil {
		t.Fatal(err)
	}
	name, err := queue.New(r.s.e.Config.Queue()).Put(d, o.Counter-1)
	if err != nil {
		t.Fatal(err)
	}
	r.s.run("sign root:" + name + " -key root-key")
	out, _ := r.s.exec("chain submit")
	if !strings.Contains(out, "not sent") || !strings.Contains(out, "writ anchor remove") || slices.Contains(r.seen(), "broadcast") {
		t.Fatalf("chain submit of a queued AnchorSet:\n%s\nsteps %q", out, r.seen())
	}
	if n := len(r.ledger().State().Control().Anchors); n != 3 {
		t.Fatalf("%d anchors", n)
	}
}

func TestAnchorRemoveOfFourWithOneSilent(t *testing.T) {
	for _, c := range []struct {
		name   string
		remove int
		want   string
	}{
		{"a live anchor", 2, "give no fresh pulse"},
		{"the silent anchor", 3, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newJoinRig(t, 1)
			r.grow(3)
			r.down[5] = true
			v := r.ledger().State().Control().Anchors[c.remove].Validator
			out, err := r.s.exec(fmt.Sprintf("anchor remove %x -key root-key", v[:]))
			switch {
			case c.want == "" && err != nil:
				t.Fatalf("%v\n%s", err, out)
			case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "a003")):
				t.Fatalf("got %v, want %q naming the silent anchor\n%s", err, c.want, out)
			case c.want != "" && slices.Contains(r.seen(), "broadcast"):
				t.Fatal("sent")
			}
		})
	}
}

func TestAnchorRemoveWaitsForAQueuedRevoke(t *testing.T) {
	r := newJoinRig(t, 1)
	r.addDirect(r.nc, "nc", rigStart+1)
	r.set = []int{0, 1}
	r.queueRevoke()()
	cmd := fmt.Sprintf("anchor remove %x -key root-key", r.nc.Validator[:])
	if out, err := r.s.exec(cmd); err == nil || !strings.Contains(err.Error(), "send it first with writ chain submit") || slices.Contains(r.seen(), "broadcast") {
		t.Fatalf("%v\n%s\nsteps %q", err, out, r.seen())
	}
	revokes, _ := filepath.Glob(filepath.Join(r.s.e.Config.Queue(), "root", "revoke-*"))
	for _, f := range revokes {
		if err := os.Remove(f); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := r.s.exec(cmd); err != nil || !strings.Contains(out, "removed in block") {
		t.Fatalf("%v\n%s", err, out)
	}
}

package invite

import (
	"bytes"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/crn4/writ/bundle"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/draft"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
)

const (
	chainID   = "writ-test"
	anchorURL = "https://192.0.2.10:26658"
)

var start = time.Unix(1_900_000_000, 0)

func clock() time.Time { return start }

func private(t testing.TB, seed string) sig.PrivateKey {
	t.Helper()
	s := sha256.Sum256([]byte(seed))
	k, err := sig.NewPrivateKey(sig.Ed25519, s[:])
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func public(t testing.TB, seed string) op.PubKey {
	t.Helper()
	k := private(t, seed)
	p := k.Public()
	o, err := op.NewPubKey(p.Alg(), p.AppendBytes(nil))
	if err != nil {
		t.Fatal(err)
	}
	return o
}

type net struct {
	chain  string
	url    string
	anchor string
}

var home = net{chainID, anchorURL, "anchor"}

func anchorsOf(urls string) []bundle.Anchor {
	var out []bundle.Anchor
	for _, u := range strings.Split(urls, ",") {
		out = append(out, bundle.Anchor{URL: u})
	}
	return out
}

func makeBundle(t testing.TB, n net) []byte {
	t.Helper()
	g := genesis.Genesis{ChainID: n.chain, Time: 1_800_000_000, Params: params.Default(), Threshold: 1,
		RootKeys: []genesis.Key{genesis.KeyOf(public(t, "root"))},
		Anchors:  []genesis.Anchor{{Validator: hex.EncodeToString(public(t, "validator").Bytes), Freshness: genesis.KeyOf(public(t, n.anchor))}}}
	g.Params.NetworkPrefix = params.ULA{0xfd, 1, 2, 3, 4, 5}
	gj, err := genesis.Marshal(&g)
	if err != nil {
		t.Fatal(err)
	}
	srv := public(t, "server")
	raw, err := bundle.Marshal(&bundle.Bundle{Version: bundle.Version, Network: "writ", Genesis: gj,
		Anchors: anchorsOf(n.url), AnchorKeys: []genesis.Key{genesis.KeyOf(public(t, n.anchor))},
		TrustHeight: 42, TrustHash: strings.Repeat("ab", 32),
		Server: bundle.Server{Node: genesis.KeyOf(srv), Endpoint: "192.0.2.7:51820",
			Address: netip.AddrFrom16(dataplane.Address(g.Params.NetworkPrefix, srv.Bytes)).String(), Name: "server.infra.writ.internal"}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func device(t testing.TB, seed string) Request {
	t.Helper()
	r := Request{Node: public(t, seed), Name: []byte("laptop"), Platform: Linux}
	copy(r.WireGuard[:], bytes.Repeat([]byte{7}, 32))
	return r
}

func enroll(t testing.TB, r Request, edit func(*op.Op)) *draft.Draft {
	t.Helper()
	owner := public(t, "owner").ID()
	o := op.Op{ChainID: []byte(chainID), Author: owner, Counter: 3, NotAfter: 100, Kind: op.KindEnroll}
	o.Body.Enroll = op.Enroll{Node: r.Node, WireGuard: r.WireGuard, Name: r.Name, Owner: op.Owner{Personal: true, Subject: owner}}
	if edit != nil {
		edit(&o)
	}
	lim := params.Default().Limits
	d, err := draft.New(&o, op.KeyID{}, &lim)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func host(t testing.TB) *Host {
	t.Helper()
	h, err := NewHost([]byte(chainID), anchorURL, public(t, "anchor"), start.Add(5*time.Minute), clock, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func ticket(t testing.TB, h *Host) Ticket {
	t.Helper()
	p, err := ParseTicket(h.Ticket().String())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func guest(t testing.TB, h *Host, r Request) (*Guest, []byte) {
	t.Helper()
	g, hello, err := NewGuest(ticket(t, h), r, clock, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return g, hello
}

type run struct {
	h     *Host
	g     *Guest
	d     *draft.Draft
	req   Request
	offer []byte
}

func offered(t testing.TB) *run {
	t.Helper()
	h := host(t)
	r := device(t, "node")
	g, hello := guest(t, h, r)
	got, err := h.Request(hello)
	if err != nil {
		t.Fatal(err)
	}
	d := enroll(t, got, nil)
	box, err := h.Offer(makeBundle(t, home), d)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Offer(box); err != nil {
		t.Fatal(err)
	}
	return &run{h: h, g: g, d: d, req: r, offer: box}
}

func TestInvitation(t *testing.T) {
	x := offered(t)
	confirm, err := x.h.Check(x.g.Code())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x.g.Confirm(confirm); err != nil {
		t.Fatal(err)
	}
	k := private(t, "node")
	s, err := x.g.Sign(&k, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := x.h.Signature(s); err != nil {
		t.Fatal(err)
	}
	slot := -1
	for i, id := range x.d.Slots() {
		if id == x.req.Node.ID() {
			slot = i
		}
	}
	if slot < 0 || !x.d.Signed(slot) {
		t.Fatal("the node slot of the draft is not signed")
	}
	n, err := x.h.Notice(Notice{Outcome: Added, Height: 77})
	if err != nil {
		t.Fatal(err)
	}
	got, err := x.g.Notice(n)
	if err != nil || got != (Notice{Outcome: Added, Height: 77}) {
		t.Fatalf("notice %+v %v", got, err)
	}
	if _, err := x.h.Check("000000"); !errors.Is(err, ErrClosed) {
		t.Fatalf("host after the notice: %v", err)
	}
}

func TestCodes(t *testing.T) {
	for _, tc := range []struct {
		name  string
		code  func(*run) string
		host  error
		guest error
	}{
		{"wrong device code closes the host", func(x *run) string { return flip(x.g.Code()) }, ErrCode, nil},
		{"short code", func(x *run) string { return x.g.Code()[:5] }, ErrCode, nil},
		{"empty code", func(*run) string { return "" }, ErrCode, nil},
		{"wrong confirm closes the device", nil, nil, ErrCode},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := offered(t)
			if tc.code != nil {
				if _, err := x.h.Check(tc.code(x)); !errors.Is(err, tc.host) {
					t.Fatalf("host: %v", err)
				}
				if _, err := x.h.Check(x.g.Code()); !errors.Is(err, ErrClosed) {
					t.Fatalf("second try after a wrong code: %v", err)
				}
				return
			}
			confirm, err := x.h.Check(x.g.Code())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := x.g.Confirm(flip(confirm)); !errors.Is(err, tc.guest) {
				t.Fatalf("guest: %v", err)
			}
			k := private(t, "node")
			if _, err := x.g.Sign(&k, rand.Reader); !errors.Is(err, ErrClosed) {
				t.Fatalf("sign after a wrong confirm: %v", err)
			}
		})
	}
}

func flip(code string) string {
	b := []byte(code)
	b[0] = '0' + (b[0]-'0'+1)%10
	return string(b)
}

func TestSignNeedsTheOwnersConfirm(t *testing.T) {
	x := offered(t)
	k := private(t, "node")
	if _, err := x.g.Sign(&k, rand.Reader); !errors.Is(err, ErrOrder) {
		t.Fatalf("sign before the confirm: %v", err)
	}
	if _, err := x.g.Confirm("000000"); !errors.Is(err, ErrClosed) {
		t.Fatalf("after an out-of-order call: %v", err)
	}
}

func TestTheCodeIgnoresTheOffer(t *testing.T) {
	h := host(t)
	g, hello := guest(t, h, device(t, "node"))
	got, err := h.Request(hello)
	if err != nil {
		t.Fatal(err)
	}
	var codes []string
	for i := range 3 {
		hc, gc := *h, *g
		box, err := hc.Offer(makeBundle(t, home), enroll(t, got, func(o *op.Op) { o.Counter += uint64(i); o.NotAfter += uint64(7 * i) }))
		if err != nil {
			t.Fatal(err)
		}
		if err := gc.Offer(box); err != nil {
			t.Fatal(err)
		}
		codes = append(codes, gc.Code())
	}
	if codes[0] != codes[1] || codes[1] != codes[2] {
		t.Fatalf("the code changed with the offer: %v", codes)
	}
}

func TestSubstitutedTicket(t *testing.T) {
	real := host(t)
	fake := host(t)
	r := device(t, "node")
	g, hello := guest(t, fake, r)
	got, err := fake.Request(hello)
	if err != nil {
		t.Fatal(err)
	}
	x := device(t, "attacker")
	x.Name = got.Name
	_, xhello := guest(t, real, x)
	if _, err := real.Request(xhello); err != nil {
		t.Fatal(err)
	}
	if _, err := real.Offer(makeBundle(t, home), enroll(t, x, nil)); err != nil {
		t.Fatal(err)
	}
	box, err := fake.Offer(makeBundle(t, home), enroll(t, got, nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Offer(box); err != nil {
		t.Fatal(err)
	}
	if want := real.s.code(labelCode, real.hello, real.nonce[:]); g.Code() == want {
		t.Skip("one in a million: the two sessions share a code")
	}
	if _, err := real.Check(g.Code()); !errors.Is(err, ErrCode) {
		t.Fatalf("the real Mac accepted the code of a substituted ticket: %v", err)
	}
}

func TestForgedNonce(t *testing.T) {
	h := host(t)
	g, hello := guest(t, h, device(t, "node"))
	got, err := h.Request(hello)
	if err != nil {
		t.Fatal(err)
	}
	h.nonce[0] ^= 1
	box, err := h.Offer(makeBundle(t, home), enroll(t, got, nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Offer(box); !errors.Is(err, ErrMessage) {
		t.Fatalf("an offer that breaks the commitment: %v", err)
	}
}

func TestOneRequest(t *testing.T) {
	h := host(t)
	_, hello := guest(t, h, device(t, "node"))
	_, other := guest(t, h, device(t, "other"))
	if _, err := h.Request(hello); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Request(other); !errors.Is(err, ErrOrder) {
		t.Fatalf("second request: %v", err)
	}
	if _, err := h.Offer(makeBundle(t, home), enroll(t, device(t, "node"), nil)); !errors.Is(err, ErrClosed) {
		t.Fatalf("offer after a second request: %v", err)
	}
}

func TestReflection(t *testing.T) {
	x := offered(t)
	if _, err := x.g.Notice(x.offer); !errors.Is(err, ErrMessage) {
		t.Fatalf("the offer replayed as a notice: %v", err)
	}
	y := offered(t)
	confirm, err := y.h.Check(y.g.Code())
	if err != nil {
		t.Fatal(err)
	}
	if err := y.h.Signature(y.offer); !errors.Is(err, ErrMessage) {
		t.Fatalf("the offer reflected as a signature: %v", err)
	}
	_ = confirm
}

func TestTampering(t *testing.T) {
	for _, tc := range []struct {
		name string
		at   func(*testing.T)
	}{
		{"request", func(t *testing.T) {
			h := host(t)
			_, hello := guest(t, h, device(t, "node"))
			hello[len(hello)-1] ^= 1
			if _, err := h.Request(hello); !errors.Is(err, ErrMessage) {
				t.Fatal(err)
			}
		}},
		{"offer", func(t *testing.T) {
			h := host(t)
			g, hello := guest(t, h, device(t, "node"))
			got, _ := h.Request(hello)
			box, _ := h.Offer(makeBundle(t, home), enroll(t, got, nil))
			box[3] ^= 1
			if err := g.Offer(box); !errors.Is(err, ErrMessage) {
				t.Fatal(err)
			}
		}},
		{"signature", func(t *testing.T) {
			x := offered(t)
			confirm, _ := x.h.Check(x.g.Code())
			_, _ = x.g.Confirm(confirm)
			k := private(t, "node")
			s, _ := x.g.Sign(&k, rand.Reader)
			s[0] ^= 1
			if err := x.h.Signature(s); !errors.Is(err, ErrMessage) {
				t.Fatal(err)
			}
		}},
		{"low-order guest key", func(t *testing.T) {
			h := host(t)
			th := h.Ticket()
			zero := make([]byte, 32)
			salt := append(append(append(append([]byte(nil), sessionDomain...), func() []byte { x := th.hash(); return x[:] }()...), th.Host[:]...), zero...)
			prk, err := hkdf.Extract(sha256.New, zero, salt)
			if err != nil {
				t.Fatal(err)
			}
			s := &session{prk: prk}
			r := device(t, "node")
			if _, err := h.Request(appendHello(nil, zero, s.seal(labelRequest, r.append(nil)))); !errors.Is(err, ErrMessage) {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, tc.at)
	}
}

func TestSignatureOfAnotherKey(t *testing.T) {
	x := offered(t)
	confirm, _ := x.h.Check(x.g.Code())
	if _, err := x.g.Confirm(confirm); err != nil {
		t.Fatal(err)
	}
	k := private(t, "other")
	if _, err := x.g.Sign(&k, rand.Reader); !errors.Is(err, ErrForeign) {
		t.Fatalf("sign with a key that is not in the request: %v", err)
	}
}

func late() time.Time { return start.Add(Lifetime) }

func TestExpiry(t *testing.T) {
	h := host(t)
	if _, _, err := NewGuest(ticket(t, h), device(t, "node"), late, rand.Reader); !errors.Is(err, ErrExpired) {
		t.Fatalf("new guest: %v", err)
	}
	x := offered(t)
	x.h.now = late
	if _, err := x.h.Check(x.g.Code()); !errors.Is(err, ErrExpired) {
		t.Fatalf("host: %v", err)
	}
	y := offered(t)
	y.g.now = late
	if _, err := y.g.Confirm("000000"); !errors.Is(err, ErrExpired) {
		t.Fatalf("guest confirm: %v", err)
	}
	z := offered(t)
	confirm, _ := z.h.Check(z.g.Code())
	if _, err := z.g.Confirm(confirm); err != nil {
		t.Fatal(err)
	}
	z.g.now = late
	k := private(t, "node")
	if _, err := z.g.Sign(&k, rand.Reader); !errors.Is(err, ErrExpired) {
		t.Fatalf("guest sign: %v", err)
	}
	h2 := host(t)
	g, hello := guest(t, h2, device(t, "node"))
	got, _ := h2.Request(hello)
	box, _ := h2.Offer(makeBundle(t, home), enroll(t, got, nil))
	g.now = late
	if err := g.Offer(box); !errors.Is(err, ErrExpired) {
		t.Fatalf("guest offer: %v", err)
	}
}

func TestLifetime(t *testing.T) {
	for _, d := range []time.Duration{0, -time.Second, Lifetime + time.Second, 365 * 24 * time.Hour} {
		if _, err := NewHost([]byte(chainID), anchorURL, public(t, "anchor"), start.Add(d), clock, rand.Reader); !errors.Is(err, ErrExpiry) {
			t.Errorf("expiry in %v: %v", d, err)
		}
	}
	if _, err := NewHost([]byte(strings.Repeat("c", op.MaxChainID+1)), anchorURL, public(t, "anchor"), start.Add(time.Minute), clock, rand.Reader); !errors.Is(err, ErrTicket) {
		t.Errorf("long chain ID: %v", err)
	}
	h, err := NewHost([]byte(strings.Repeat("c", op.MaxChainID)), "https://"+strings.Repeat("a", maxURL-14)+":26658", public(t, "anchor"), start.Add(Lifetime), clock, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if s := h.Ticket().String(); len(s) > maxTicket {
		t.Fatalf("the largest ticket is %d characters", len(s))
	}
	if _, err := ParseTicket(h.Ticket().String()); err != nil {
		t.Fatalf("the largest ticket does not parse: %v", err)
	}
}

func TestCommitment(t *testing.T) {
	h := host(t)
	tk := h.Ticket()
	sum := sha256.Sum256(append(append([]byte("writ/invite-commit\x00"), tk.Host[:]...), h.nonce[:]...))
	if !bytes.Equal(tk.Commit[:], sum[:commitSize]) {
		t.Fatal("the commitment is not the documented formula")
	}
}

func TestTheCodeNeedsTheNonce(t *testing.T) {
	x := offered(t)
	code := x.g.Code()
	hc := *x.h
	hc.nonce[0] ^= 1
	if _, err := hc.Check(code); !errors.Is(err, ErrCode) {
		t.Fatalf("a code without the Mac's nonce: %v", err)
	}
}

func TestConfirmIsNotTheDeviceCode(t *testing.T) {
	x := offered(t)
	code := x.g.Code()
	if _, err := x.h.Check(code); err != nil {
		t.Fatal(err)
	}
	if _, err := x.g.Confirm(code); !errors.Is(err, ErrCode) {
		t.Fatalf("the device code accepted as the confirm: %v", err)
	}
}

func TestAddedOnlyAfterTheSignature(t *testing.T) {
	x := offered(t)
	if _, err := x.h.Notice(Notice{Outcome: Added, Height: 5}); !errors.Is(err, ErrOrder) {
		t.Fatalf("host: %v", err)
	}
	if _, err := x.h.Check(x.g.Code()); !errors.Is(err, ErrClosed) {
		t.Fatalf("the host stays open after a refused notice: %v", err)
	}
	y := offered(t)
	confirm, _ := y.h.Check(y.g.Code())
	if _, err := y.g.Confirm(confirm); err != nil {
		t.Fatal(err)
	}
	box := y.h.s.seal(labelNotice, (&Notice{Outcome: Added, Height: 5}).append(nil))
	if _, err := y.g.Notice(box); !errors.Is(err, ErrMessage) {
		t.Fatalf("guest: %v", err)
	}
}

func TestNoticeClosesTheHost(t *testing.T) {
	h := host(t)
	if _, err := h.Notice(Notice{Outcome: Cancelled}); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
	_, hello := guest(t, h, device(t, "node"))
	if _, err := h.Request(hello); !errors.Is(err, ErrClosed) {
		t.Fatalf("request after a cancel: %v", err)
	}
	for _, n := range []Notice{{}, {Outcome: Refused, Height: 3}, {Outcome: 9}} {
		x := offered(t)
		if _, err := x.h.Notice(n); !errors.Is(err, ErrOrder) {
			t.Fatalf("%+v: %v", n, err)
		}
	}
}

func TestSignatureBeforeTheCode(t *testing.T) {
	x := offered(t)
	if err := x.h.Signature(make([]byte, 80)); !errors.Is(err, ErrOrder) {
		t.Fatal(err)
	}
}

func TestOfferSizeLimits(t *testing.T) {
	h := host(t)
	_, hello := guest(t, h, device(t, "node"))
	got, _ := h.Request(hello)
	if _, err := h.Offer(make([]byte, MaxMessage), enroll(t, got, nil)); !errors.Is(err, ErrMessage) {
		t.Fatalf("host, long offer: %v", err)
	}
	x := host(t)
	g, hello := guest(t, x, device(t, "node"))
	got, err := x.Request(hello)
	if err != nil {
		t.Fatal(err)
	}
	b := makeBundle(t, home)
	padded := append(append([]byte(nil), b[:len(b)-1]...), bytes.Repeat([]byte(" "), MaxMessage)...)
	o := offer{nonce: x.nonce, bundle: append(padded, '\n'), op: enroll(t, got, nil).Op.Append(nil)}
	if err := g.Offer(x.s.seal(labelOffer, o.append(nil))); !errors.Is(err, ErrMessage) {
		t.Fatalf("guest, long offer: %v", err)
	}
}

func TestAnotherSessionsMessage(t *testing.T) {
	a, b := offered(t), offered(t)
	if _, err := a.h.Check(a.g.Code()); err != nil {
		t.Fatal(err)
	}
	confirm, _ := b.h.Check(b.g.Code())
	if _, err := b.g.Confirm(confirm); err != nil {
		t.Fatal(err)
	}
	k := private(t, "node")
	s, _ := b.g.Sign(&k, rand.Reader)
	if err := a.h.Signature(s); !errors.Is(err, ErrMessage) {
		t.Fatalf("a signature from another session: %v", err)
	}
}

func TestHolderFirstLocksOutTheDevice(t *testing.T) {
	h := host(t)
	_, holder := guest(t, h, device(t, "holder"))
	g, _ := guest(t, h, device(t, "node"))
	got, err := h.Request(holder)
	if err != nil {
		t.Fatal(err)
	}
	box, err := h.Offer(makeBundle(t, home), enroll(t, got, nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Offer(box); !errors.Is(err, ErrMessage) {
		t.Fatalf("the real device opened an offer sealed for the holder: %v", err)
	}
	if g.Code() != "" {
		t.Fatal("the real device shows a code")
	}
}

func TestForeignOffer(t *testing.T) {
	otherKey := public(t, "other")
	for _, tc := range []struct {
		name string
		net  net
		edit func(*op.Op)
		want error
	}{
		{"another network's package", net{"writ-other", anchorURL, "anchor"}, nil, ErrNetwork},
		{"another anchor address", net{chainID, "https://192.0.2.11:26658", "anchor"}, nil, ErrNetwork},
		{"the invitation's anchor second in the package", net{chainID, "https://192.0.2.11:26658," + anchorURL, "anchor"}, nil, nil},
		{"another anchor key", net{chainID, anchorURL, "other-anchor"}, nil, ErrNetwork},
		{"another node key", home, func(o *op.Op) { o.Body.Enroll.Node = otherKey }, ErrForeign},
		{"another WireGuard key", home, func(o *op.Op) { o.Body.Enroll.WireGuard[0] ^= 1 }, ErrForeign},
		{"another name", home, func(o *op.Op) { o.Body.Enroll.Name = []byte("server") }, ErrForeign},
		{"another chain in the operation", home, func(o *op.Op) { o.ChainID = []byte("writ-other") }, ErrForeign},
		{"a replace", home, func(o *op.Op) {
			o.Body.Enroll.HasReplace = true
			o.Body.Enroll.Replace = op.Replace{Node: op.FactRef{Author: public(t, "old").ID(), Counter: 1}}
		}, ErrForeign},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := host(t)
			g, hello := guest(t, h, device(t, "node"))
			got, err := h.Request(hello)
			if err != nil {
				t.Fatal(err)
			}
			box, err := h.Offer(makeBundle(t, tc.net), enroll(t, got, tc.edit))
			if err != nil {
				t.Fatal(err)
			}
			if err := g.Offer(box); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if tc.want == nil {
				return
			}
			if g.Code() != "" {
				t.Fatal("a code is shown after a refused offer")
			}
		})
	}
}

func TestRequestNames(t *testing.T) {
	for _, name := range []string{"", "Laptop", "a b", "\x1b]52;c;AA==\x07", strings.Repeat("a", 64)} {
		r := device(t, "node")
		r.Name = []byte(name)
		if _, _, err := NewGuest(ticket(t, host(t)), r, clock, rand.Reader); !errors.Is(err, ErrMessage) {
			t.Fatalf("%q: %v", name, err)
		}
	}
}

func TestTicket(t *testing.T) {
	h := host(t)
	s := h.Ticket().String()
	got, err := ParseTicket("  " + s + "\n")
	if err != nil {
		t.Fatal(err)
	}
	if got.Mailbox() != h.Ticket().Mailbox() || got.hash() != h.Ticket().hash() {
		t.Fatal("round trip changed the ticket")
	}
	bad := func(x Ticket) string { return x.String() }
	cases := map[string]string{
		"no prefix":      strings.TrimPrefix(s, prefix),
		"a URL scheme":   "writ://" + strings.TrimPrefix(s, prefix),
		"padding":        s + "=",
		"trailing bytes": prefix + strings.TrimPrefix(s, prefix) + "AA",
		"too long":       s + strings.Repeat("A", maxTicket),
		"http":           bad(Ticket{ChainID: []byte(chainID), URL: "http://anchor.example", Anchor: public(t, "anchor")}),
		"a path":         bad(Ticket{ChainID: []byte(chainID), URL: "https://anchor.example/x", Anchor: public(t, "anchor")}),
		"user info":      bad(Ticket{ChainID: []byte(chainID), URL: "https://u@anchor.example", Anchor: public(t, "anchor")}),
		"a control byte": bad(Ticket{ChainID: []byte(chainID), URL: "https://anchor.example:1\x1b", Anchor: public(t, "anchor")}),
		"non-ASCII":      bad(Ticket{ChainID: []byte(chainID), URL: "https://anchör.example:1", Anchor: public(t, "anchor")}),
		"trailing slash": bad(Ticket{ChainID: []byte(chainID), URL: anchorURL + "/", Anchor: public(t, "anchor")}),
		"empty query":    bad(Ticket{ChainID: []byte(chainID), URL: anchorURL + "?", Anchor: public(t, "anchor")}),
		"empty chain":    bad(Ticket{URL: anchorURL, Anchor: public(t, "anchor")}),
	}
	for name, s := range cases {
		if _, err := ParseTicket(s); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if len(s) > 300 {
		t.Fatalf("the ticket is %d characters", len(s))
	}
}

func TestNewHostRefuses(t *testing.T) {
	for _, u := range []string{"http://a.example", "https://", "https://a.example/p", ""} {
		if _, err := NewHost([]byte(chainID), u, public(t, "anchor"), start.Add(time.Minute), clock, rand.Reader); !errors.Is(err, ErrURL) {
			t.Errorf("%q: %v", u, err)
		}
	}
}

func FuzzParseTicket(f *testing.F) {
	f.Add(host(f).Ticket().String())
	f.Add(prefix)
	f.Fuzz(func(t *testing.T, s string) {
		x, err := ParseTicket(s)
		if err != nil {
			return
		}
		if y, err := ParseTicket(x.String()); err != nil || !bytes.Equal(y.append(nil), x.append(nil)) {
			t.Fatalf("not stable: %v", err)
		}
	})
}

func FuzzHostRequest(f *testing.F) {
	h := host(f)
	_, hello := guest(f, h, device(f, "node"))
	f.Add(hello)
	f.Fuzz(func(t *testing.T, b []byte) {
		x := *h
		r, err := x.Request(b)
		if err == nil && !r.valid() {
			t.Fatal("an invalid request was accepted")
		}
	})
}

func FuzzDecode(f *testing.F) {
	r := device(f, "node")
	n := Notice{Outcome: Added, Height: 9}
	o := offer{bundle: []byte("{}"), op: []byte{1}}
	f.Add(byte(0), r.append(nil))
	f.Add(byte(1), n.append(nil))
	f.Add(byte(2), o.append(nil))
	f.Fuzz(func(t *testing.T, which byte, b []byte) {
		switch which % 3 {
		case 0:
			if v, err := decodeRequest(b); err == nil && !bytes.Equal(v.append(nil), b) {
				t.Fatal("request: not canonical")
			}
		case 1:
			if v, err := decodeNotice(b); err == nil && !bytes.Equal(v.append(nil), b) {
				t.Fatal("notice: not canonical")
			}
		case 2:
			if v, err := decodeOffer(b); err == nil && !bytes.Equal(v.append(nil), b) {
				t.Fatal("offer: not canonical")
			}
		}
	})
}

func TestEachMessageHasItsOwnKey(t *testing.T) {
	x := offered(t)
	labels := []string{labelRequest, labelOffer, labelSign, labelNotice}
	for _, a := range labels {
		box := x.h.s.seal(a, []byte("plain"))
		for _, b := range labels {
			_, err := x.h.s.open(b, box)
			if (err == nil) != (a == b) {
				t.Fatalf("sealed as %s, opened as %s: %v", a, b, err)
			}
		}
	}
}

func TestTheReturnedOfferIsACopy(t *testing.T) {
	x := offered(t)
	confirm, _ := x.h.Check(x.g.Code())
	off, err := x.g.Confirm(confirm)
	if err != nil {
		t.Fatal(err)
	}
	off.Op.Body.Enroll.Name[0] = 'x'
	off.Bundle[0] = 'x'
	k := private(t, "node")
	s, err := x.g.Sign(&k, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := x.h.Signature(s); err != nil {
		t.Fatalf("an edit of the returned offer changed what the device signed: %v", err)
	}
}

func TestHostCodeIsTheConfirm(t *testing.T) {
	x := offered(t)
	want := x.g.HostCode()
	if len(want) != 6 {
		t.Fatalf("host code %q", want)
	}
	confirm, err := x.h.Check(x.g.Code())
	if err != nil {
		t.Fatal(err)
	}
	if confirm != want {
		t.Fatalf("the device shows %s, the computer %s", want, confirm)
	}
	if _, err := x.g.Confirm(want); err != nil {
		t.Fatal(err)
	}
	if got := x.g.HostCode(); got != "" {
		t.Fatalf("host code after the confirm: %q", got)
	}
	fresh := offered(t)
	fresh.g.Close()
	if got := fresh.g.HostCode(); got != "" {
		t.Fatalf("host code after close: %q", got)
	}
}

func TestWrongCodeLeavesOnlyCancelled(t *testing.T) {
	for _, n := range []Notice{{Outcome: Added, Height: 1}, {Outcome: Refused}} {
		x := offered(t)
		if _, err := x.h.Check(flip(x.g.Code())); !errors.Is(err, ErrCode) {
			t.Fatal(err)
		}
		if _, err := x.h.Notice(n); !errors.Is(err, ErrOrder) {
			t.Fatalf("%v after a wrong code: %v", n.Outcome, err)
		}
	}
	x := offered(t)
	if _, err := x.h.Check(flip(x.g.Code())); !errors.Is(err, ErrCode) {
		t.Fatal(err)
	}
	msg, err := x.h.Notice(Notice{Outcome: Cancelled})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x.h.Notice(Notice{Outcome: Cancelled}); !errors.Is(err, ErrClosed) {
		t.Fatalf("a second notice: %v", err)
	}
	if _, err := x.g.Confirm(x.g.HostCode()); err != nil {
		t.Fatal(err)
	}
	k := private(t, "node")
	if _, err := x.g.Sign(&k, rand.Reader); err != nil {
		t.Fatal(err)
	}
	if got, err := x.g.Notice(msg); err != nil || got.Outcome != Cancelled {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestRequestPlatforms(t *testing.T) {
	for _, c := range []struct {
		p     Platform
		ok    bool
		phone bool
		name  string
	}{
		{0, false, false, "unknown"},
		{Linux, true, false, "linux"},
		{MacOS, true, false, "macos"},
		{IOS, true, true, "ios"},
		{Android, true, true, "android"},
		{Android + 1, false, false, "unknown"},
	} {
		r := device(t, "node")
		r.Platform = c.p
		got, err := decodeRequest(r.append(nil))
		if (err == nil) != c.ok || c.ok && got.Platform != c.p || c.p.Phone() != c.phone || c.p.String() != c.name {
			t.Errorf("platform %d: %+v %v phone %v %s", c.p, got.Platform, err, c.p.Phone(), c.p)
		}
	}
	if Android != 4 {
		t.Fatalf("Android is %d on the wire", Android)
	}
}

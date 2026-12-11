package anchor

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crn4/writ/anchor/limit"
	"github.com/crn4/writ/invite"
	"github.com/crn4/writ/invite/mailbox"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

var boxChain = []byte("writ-box")

var boxNow = time.Unix(1_900_000_000, 0)

type boxRig struct {
	m      *mailboxes
	keys   map[string]sig.PrivateKey
	clock  time.Time
	recent bool
}

func boxKey(t testing.TB, seed string) sig.PrivateKey {
	t.Helper()
	s := sha256.Sum256([]byte(seed))
	k, err := sig.NewPrivateKey(sig.Ed25519, s[:])
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func boxPub(k *sig.PrivateKey) op.PubKey {
	p := k.Public()
	o, _ := op.NewPubKey(p.Alg(), p.AppendBytes(nil))
	return o
}

func newBoxRig(t testing.TB, cfg MailboxConfig, signers ...string) *boxRig {
	t.Helper()
	r := &boxRig{keys: map[string]sig.PrivateKey{}, clock: boxNow, recent: true}
	d := &directory{}
	for _, s := range signers {
		k := boxKey(t, s)
		r.keys[s] = k
		d.signers = append(d.signers, signer{id: boxPub(&k).ID(), key: k.Public()})
	}
	d.signers = sortedSigners(d.signers)
	var view atomic.Pointer[directory]
	view.Store(d)
	r.m = newMailboxes(string(boxChain), cfg, &view, func(uint64, *[32]byte) bool { return r.recent })
	r.m.now = func() time.Time { return r.clock }
	return r
}

func sortedSigners(s []signer) []signer {
	for i := range s {
		for j := i + 1; j < len(s); j++ {
			if compareIDs(&s[j].id, &s[i].id) < 0 {
				s[i], s[j] = s[j], s[i]
			}
		}
	}
	return s
}

func mailboxID(seed string) invite.Mailbox {
	return invite.Mailbox(sha256.Sum256([]byte(seed)))
}

func (r *boxRig) openBody(t testing.TB, who string, id invite.Mailbox, expires time.Time) []byte {
	t.Helper()
	k, ok := r.keys[who]
	if !ok {
		k = boxKey(t, who)
	}
	o := invite.Open{Mailbox: id, Key: boxPub(&k), Height: 10, Expires: uint64(expires.Unix())}
	if err := o.Sign(&k, boxChain, rand.Reader); err != nil {
		t.Fatal(err)
	}
	return o.Append(nil)
}

func (r *boxRig) open(t testing.TB, who string, id invite.Mailbox) invite.Token {
	t.Helper()
	tok, err := r.m.open(r.openBody(t, who, id, r.clock.Add(invite.Lifetime)))
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func putBody(id invite.Mailbox, side invite.Side, i uint8, tok invite.Token, payload string) []byte {
	p := invite.Put{Slot: invite.Slot{Mailbox: id, Side: side, Index: i, Token: tok}, Payload: []byte(payload)}
	return p.Append(nil)
}

func slotBody(id invite.Mailbox, side invite.Side, i uint8, tok invite.Token) []byte {
	s := invite.Slot{Mailbox: id, Side: side, Index: i, Token: tok}
	return s.Append(nil)
}

func TestMailboxOpen(t *testing.T) {
	cfg := DefaultMailboxConfig()
	for _, tc := range []struct {
		name string
		edit func(*boxRig) []byte
		want error
	}{
		{"a subject", func(r *boxRig) []byte { return r.openBody(t, "owner", mailboxID("a"), boxNow.Add(invite.Lifetime)) }, nil},
		{"a stranger", func(r *boxRig) []byte { return r.openBody(t, "stranger", mailboxID("a"), boxNow.Add(invite.Lifetime)) }, ErrNoSigner},
		{"a stale head", func(r *boxRig) []byte {
			r.recent = false
			return r.openBody(t, "owner", mailboxID("a"), boxNow.Add(invite.Lifetime))
		}, ErrStale},
		{"expired", func(r *boxRig) []byte { return r.openBody(t, "owner", mailboxID("a"), boxNow) }, ErrExpiry},
		{"too long", func(r *boxRig) []byte {
			return r.openBody(t, "owner", mailboxID("a"), boxNow.Add(invite.Lifetime+2*time.Minute))
		}, ErrExpiry},
		{"a bent signature", func(r *boxRig) []byte {
			b := r.openBody(t, "owner", mailboxID("a"), boxNow.Add(invite.Lifetime))
			b[len(b)-1] ^= 1
			return b
		}, ErrSignature},
		{"another chain", func(r *boxRig) []byte {
			k := r.keys["owner"]
			o := invite.Open{Mailbox: mailboxID("a"), Key: boxPub(&k), Height: 10, Expires: uint64(boxNow.Add(invite.Lifetime).Unix())}
			_ = o.Sign(&k, []byte("writ-other"), rand.Reader)
			return o.Append(nil)
		}, ErrSignature},
		{"garbage", func(*boxRig) []byte { return []byte{1, 2, 3} }, invite.ErrWire},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newBoxRig(t, cfg, "owner")
			if _, err := r.m.open(tc.edit(r)); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestMailboxOwners(t *testing.T) {
	cfg := DefaultMailboxConfig()
	cfg.MaxBoxes = 2
	r := newBoxRig(t, cfg, "a", "b", "c")
	first := r.open(t, "a", mailboxID("1"))
	r.open(t, "a", mailboxID("2"))
	if err := r.m.put(putBody(mailboxID("1"), invite.HostSide, 0, first, "x")); !errors.Is(err, ErrNoBox) {
		t.Fatalf("a subject's earlier invitation is still open: %v", err)
	}
	if _, err := r.m.open(r.openBody(t, "b", mailboxID("2"), boxNow.Add(time.Minute))); !errors.Is(err, ErrSlot) {
		t.Fatalf("another subject took over a mailbox: %v", err)
	}
	r.open(t, "b", mailboxID("3"))
	if _, err := r.m.open(r.openBody(t, "c", mailboxID("4"), boxNow.Add(time.Minute))); !errors.Is(err, ErrBusy) {
		t.Fatalf("over the limit: %v", err)
	}
	r.clock = r.clock.Add(invite.Lifetime)
	r.open(t, "c", mailboxID("4"))
}

func TestMailboxPut(t *testing.T) {
	id := mailboxID("box")
	for _, tc := range []struct {
		name  string
		steps func(r *boxRig, tok invite.Token) error
		want  error
	}{
		{"guest request", func(r *boxRig, _ invite.Token) error {
			return r.m.put(putBody(id, invite.GuestSide, 0, invite.Token{}, "R"))
		}, nil},
		{"the same request again", func(r *boxRig, _ invite.Token) error {
			_ = r.m.put(putBody(id, invite.GuestSide, 0, invite.Token{}, "R"))
			return r.m.put(putBody(id, invite.GuestSide, 0, invite.Token{}, "R"))
		}, nil},
		{"a second request closes the box", func(r *boxRig, tok invite.Token) error {
			_ = r.m.put(putBody(id, invite.GuestSide, 0, invite.Token{}, "R"))
			if err := r.m.put(putBody(id, invite.GuestSide, 0, invite.Token{}, "R2")); !errors.Is(err, ErrNoBox) {
				return err
			}
			return r.m.put(putBody(id, invite.HostSide, 0, tok, "A"))
		}, ErrNoBox},
		{"a signature before the request", func(r *boxRig, _ invite.Token) error {
			return r.m.put(putBody(id, invite.GuestSide, 1, invite.Token{}, "S"))
		}, ErrSlot},
		{"a notice before the offer", func(r *boxRig, tok invite.Token) error {
			return r.m.put(putBody(id, invite.HostSide, 1, tok, "N"))
		}, ErrSlot},
		{"host without the token", func(r *boxRig, _ invite.Token) error {
			return r.m.put(putBody(id, invite.HostSide, 0, invite.Token{1}, "A"))
		}, ErrToken},
		{"host with the token", func(r *boxRig, tok invite.Token) error { return r.m.put(putBody(id, invite.HostSide, 0, tok, "A")) }, nil},
		{"host rewrites", func(r *boxRig, tok invite.Token) error {
			_ = r.m.put(putBody(id, invite.HostSide, 0, tok, "A"))
			return r.m.put(putBody(id, invite.HostSide, 0, tok, "B"))
		}, ErrSlot},
		{"unknown box", func(r *boxRig, _ invite.Token) error {
			return r.m.put(putBody(mailboxID("other"), invite.GuestSide, 0, invite.Token{}, "R"))
		}, ErrNoBox},
		{"expired box", func(r *boxRig, _ invite.Token) error {
			r.clock = r.clock.Add(invite.Lifetime)
			return r.m.put(putBody(id, invite.GuestSide, 0, invite.Token{}, "R"))
		}, ErrNoBox},
		{"empty payload", func(r *boxRig, _ invite.Token) error {
			return r.m.put(putBody(id, invite.GuestSide, 0, invite.Token{}, ""))
		}, invite.ErrWire},
		{"cancel", func(r *boxRig, tok invite.Token) error {
			if err := r.m.close(slotBody(id, invite.HostSide, 0, tok)); err != nil {
				return err
			}
			return r.m.put(putBody(id, invite.GuestSide, 0, invite.Token{}, "R"))
		}, ErrNoBox},
		{"cancel without the token", func(r *boxRig, _ invite.Token) error {
			return r.m.close(slotBody(id, invite.HostSide, 0, invite.Token{}))
		}, ErrToken},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newBoxRig(t, DefaultMailboxConfig(), "owner")
			tok := r.open(t, "owner", id)
			if err := tc.steps(r, tok); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestMailboxGet(t *testing.T) {
	cfg := DefaultMailboxConfig()
	cfg.WaitMS = 200
	cfg.MaxWaits = 2
	r := newBoxRig(t, cfg, "owner")
	id := mailboxID("box")
	tok := r.open(t, "owner", id)
	ctx := context.Background()
	if _, err := r.m.get(ctx, slotBody(id, invite.GuestSide, 0, invite.Token{})); !errors.Is(err, ErrToken) {
		t.Fatalf("reading the device's side without the token: %v", err)
	}
	if v, err := r.m.get(ctx, slotBody(id, invite.HostSide, 0, invite.Token{})); err != nil || v != nil {
		t.Fatalf("an empty slot after the wait: %q %v", v, err)
	}
	got := make(chan []byte, 1)
	go func() {
		v, _ := r.m.get(ctx, slotBody(id, invite.GuestSide, 0, tok))
		got <- v
	}()
	time.Sleep(20 * time.Millisecond)
	if err := r.m.put(putBody(id, invite.GuestSide, 0, invite.Token{}, "R")); err != nil {
		t.Fatal(err)
	}
	if v := <-got; string(v) != "R" {
		t.Fatalf("the waiting reader got %q", v)
	}
	first := make(chan error, 1)
	go func() {
		v, err := r.m.get(ctx, slotBody(id, invite.HostSide, 0, invite.Token{}))
		if v != nil {
			err = errors.New("unexpected value")
		}
		first <- err
	}()
	time.Sleep(20 * time.Millisecond)
	start := time.Now()
	done := make(chan struct{})
	go func() {
		r.m.get(ctx, slotBody(id, invite.HostSide, 0, invite.Token{}))
		close(done)
	}()
	if err := <-first; err != nil || time.Since(start) > 100*time.Millisecond {
		t.Fatalf("a second reader on the same side does not replace the first: %v", err)
	}
	<-done
	if r.m.waits != 0 {
		t.Fatalf("waits leaked: %d", r.m.waits)
	}
}

func TestMailboxWaitLimit(t *testing.T) {
	cfg := DefaultMailboxConfig()
	cfg.WaitMS = 300
	cfg.MaxWaits = 2
	r := newBoxRig(t, cfg, "a", "b", "c")
	ids := []invite.Mailbox{mailboxID("1"), mailboxID("2"), mailboxID("3")}
	for i, who := range []string{"a", "b", "c"} {
		r.open(t, who, ids[i])
	}
	var wg sync.WaitGroup
	for _, id := range ids[:2] {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.m.get(context.Background(), slotBody(id, invite.HostSide, 0, invite.Token{}))
		}()
	}
	time.Sleep(50 * time.Millisecond)
	start := time.Now()
	if _, err := r.m.get(context.Background(), slotBody(ids[2], invite.HostSide, 0, invite.Token{})); !errors.Is(err, ErrBusy) || time.Since(start) > 50*time.Millisecond {
		t.Fatalf("a wait over the limit: %v after %v", err, time.Since(start))
	}
	wg.Wait()
	if r.m.waits != 0 {
		t.Fatalf("waits leaked: %d", r.m.waits)
	}
}

func TestMailboxWaiterSeesTheClose(t *testing.T) {
	cfg := DefaultMailboxConfig()
	cfg.WaitMS = 5000
	r := newBoxRig(t, cfg, "owner")
	id := mailboxID("box")
	tok := r.open(t, "owner", id)
	got := make(chan error, 1)
	go func() {
		_, err := r.m.get(context.Background(), slotBody(id, invite.HostSide, 0, invite.Token{}))
		got <- err
	}()
	time.Sleep(20 * time.Millisecond)
	if err := r.m.close(slotBody(id, invite.HostSide, 0, tok)); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-got:
		if !errors.Is(err, ErrNoBox) {
			t.Fatalf("waiter: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("the waiter did not see the close")
	}
}

func TestMailboxConfig(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*MailboxConfig)
		ok   bool
	}{
		{"default", func(*MailboxConfig) {}, true},
		{"no boxes", func(c *MailboxConfig) { c.MaxBoxes = 0 }, false},
		{"waits use every connection", func(c *MailboxConfig) { c.MaxWaits = 64 }, false},
		{"no waits", func(c *MailboxConfig) { c.MaxWaits = 0 }, false},
		{"wait outlives the service timeout", func(c *MailboxConfig) { c.WaitMS = 30_000 }, false},
		{"no wait", func(c *MailboxConfig) { c.WaitMS = 0 }, false},
	} {
		c := DefaultMailboxConfig()
		tc.edit(&c)
		if err := c.Validate(30_000, 64); (err == nil) != tc.ok {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

func TestMailboxOverHTTP(t *testing.T) {
	cfg := DefaultMailboxConfig()
	cfg.WaitMS = 2000
	r := newBoxRig(t, cfg, "owner")
	mux := http.NewServeMux()
	r.m.routes(mux, limit.NewRequests(4, 4, time.Second, time.Minute).Read)
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	r.m.now = time.Now
	tc := srv.Client().Transport.(*http.Transport).TLSClientConfig
	c := mailbox.WithTLS(srv.URL, 5*time.Second, tc)
	ctx := context.Background()
	k := r.keys["owner"]
	id := mailboxID("box")
	o := invite.Open{Mailbox: id, Key: boxPub(&k), Height: 10, Expires: uint64(time.Now().Add(invite.Lifetime).Unix())}
	if err := o.Sign(&k, boxChain, rand.Reader); err != nil {
		t.Fatal(err)
	}
	tok, err := c.Open(ctx, &o)
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan []byte, 1)
	go func() {
		v, err := c.Get(ctx, &invite.Slot{Mailbox: id, Side: invite.HostSide, Index: 0})
		if err != nil {
			t.Error(err)
		}
		got <- v
	}()
	if err := c.Put(ctx, &invite.Put{Slot: invite.Slot{Mailbox: id, Side: invite.HostSide, Index: 0, Token: tok}, Payload: []byte("A")}); err != nil {
		t.Fatal(err)
	}
	if v := <-got; string(v) != "A" {
		t.Fatalf("got %q", v)
	}
	if err := c.Close(ctx, &invite.Slot{Mailbox: id, Side: invite.HostSide, Token: tok}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get(ctx, &invite.Slot{Mailbox: id, Side: invite.HostSide, Index: 0}); !errors.Is(err, mailbox.ErrGone) {
		t.Fatalf("after the close: %v", err)
	}
	if err := c.Put(ctx, &invite.Put{Slot: invite.Slot{Mailbox: id}, Payload: []byte("R")}); !errors.Is(err, mailbox.ErrGone) {
		t.Fatalf("put after the close: %v", err)
	}
}

func FuzzMailboxRequests(f *testing.F) {
	p := invite.Put{Slot: invite.Slot{Mailbox: mailboxID("box"), Side: invite.GuestSide}, Payload: []byte("x")}
	f.Add(byte(0), p.Append(nil))
	q := invite.Put{Slot: invite.Slot{Mailbox: mailboxID("box"), Side: invite.GuestSide, Index: 1}, Payload: []byte("y")}
	f.Add(byte(0), q.Append(nil))
	f.Add(byte(1), p.Slot.Append(nil))
	f.Add(byte(1), (&invite.Slot{Mailbox: mailboxID("box"), Side: invite.HostSide}).Append(nil))
	f.Add(byte(2), []byte{0x82})
	f.Fuzz(func(t *testing.T, which byte, b []byte) {
		r := newBoxRig(t, DefaultMailboxConfig(), "owner")
		r.open(t, "owner", mailboxID("box"))
		switch which % 3 {
		case 0:
			r.m.put(b)
		case 1:
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			r.m.get(ctx, b)
		case 2:
			r.m.open(b)
		}
	})
}

func TestMailboxSignersFromState(t *testing.T) {
	p := newPeerNet(t)
	m := newMailboxes(chainID, DefaultMailboxConfig(), &p.app.view, func(uint64, *[32]byte) bool { return true })
	m.now = func() time.Time { return boxNow }
	for _, tc := range []struct {
		name string
		k    sig.PrivateKey
		want error
	}{
		{"the subject", p.admin, nil},
		{"the root", p.root, nil},
		{"a node", p.srv, ErrNoSigner},
		{"the anchor", p.anchors[0], ErrNoSigner},
	} {
		o := invite.Open{Mailbox: mailboxID(tc.name), Key: boxPub(&tc.k), Height: 1, Expires: uint64(boxNow.Add(time.Minute).Unix())}
		if err := o.Sign(&tc.k, []byte(chainID), rand.Reader); err != nil {
			t.Fatal(err)
		}
		if _, err := m.open(o.Append(nil)); !errors.Is(err, tc.want) {
			t.Errorf("%s: got %v, want %v", tc.name, err, tc.want)
		}
	}
}

func TestMailboxRevokedSubject(t *testing.T) {
	p := newPeerNet(t)
	o := op.Op{ChainID: []byte(chainID), Counter: 2, NotAfter: p.time + 86400, Kind: op.KindRevokeSubject}
	o.Body.RevokeSubject = op.RevokeSubject{Subject: pub(&p.admin).ID()}
	if res := p.block(p.sign(&o)); res.TxResults[0].Code != 0 {
		t.Fatalf("revoke: %s", res.TxResults[0].Log)
	}
	m := newMailboxes(chainID, DefaultMailboxConfig(), &p.app.view, func(uint64, *[32]byte) bool { return true })
	m.now = func() time.Time { return boxNow }
	q := invite.Open{Mailbox: mailboxID("x"), Key: boxPub(&p.admin), Height: 1, Expires: uint64(boxNow.Add(time.Minute).Unix())}
	if err := q.Sign(&p.admin, []byte(chainID), rand.Reader); err != nil {
		t.Fatal(err)
	}
	if _, err := m.open(q.Append(nil)); !errors.Is(err, ErrNoSigner) {
		t.Fatalf("a revoked subject opened an invitation: %v", err)
	}
}

func TestMailboxReopenFreesWaits(t *testing.T) {
	cfg := DefaultMailboxConfig()
	cfg.WaitMS = 5000
	cfg.MaxWaits = 2
	r := newBoxRig(t, cfg, "owner", "other")
	id := mailboxID("box")
	errs := make(chan error, 8)
	for range 4 {
		r.open(t, "owner", id)
		go func() {
			_, err := r.m.get(context.Background(), slotBody(id, invite.HostSide, 0, invite.Token{}))
			errs <- err
		}()
		time.Sleep(20 * time.Millisecond)
	}
	for range 3 {
		if err := <-errs; !errors.Is(err, ErrNoBox) {
			t.Fatalf("a wait on a dropped box: %v", err)
		}
	}
	r.m.mu.Lock()
	waits := r.m.waits
	r.m.mu.Unlock()
	if waits != 1 {
		t.Fatalf("waits after re-opening: %d", waits)
	}
	r.open(t, "other", mailboxID("other"))
	go func() {
		_, err := r.m.get(context.Background(), slotBody(mailboxID("other"), invite.HostSide, 0, invite.Token{}))
		errs <- err
	}()
	time.Sleep(20 * time.Millisecond)
	r.m.mu.Lock()
	waits = r.m.waits
	r.m.mu.Unlock()
	if waits != 2 {
		t.Fatalf("another subject's read does not wait: %d", waits)
	}
	r.clock = r.clock.Add(invite.Lifetime)
	r.m.mu.Lock()
	r.m.sweepLocked(r.clock)
	r.m.mu.Unlock()
	for range 2 {
		<-errs
	}
}

func TestMailboxReplacementPassesTheCap(t *testing.T) {
	cfg := DefaultMailboxConfig()
	cfg.WaitMS = 5000
	cfg.MaxWaits = 1
	r := newBoxRig(t, cfg, "owner")
	id := mailboxID("box")
	r.open(t, "owner", id)
	first := make(chan error, 1)
	go func() {
		_, err := r.m.get(context.Background(), slotBody(id, invite.HostSide, 0, invite.Token{}))
		first <- err
	}()
	time.Sleep(20 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := r.m.get(ctx, slotBody(id, invite.HostSide, 0, invite.Token{})); err != nil {
		t.Fatalf("a reader replacing its own stale wait: %v", err)
	}
	if err := <-first; err != nil {
		t.Fatalf("the replaced wait: %v", err)
	}
}

func TestMailboxWaitsLeaveTheServiceFree(t *testing.T) {
	cfg := DefaultMailboxConfig()
	cfg.WaitMS = 3000
	cfg.MaxWaits = 2
	r := newBoxRig(t, cfg, "a", "b", "c", "d")
	r.m.now = time.Now
	mux := http.NewServeMux()
	r.m.routes(mux, limit.NewRequests(4, 4, time.Second, time.Minute).Read)
	mux.HandleFunc("POST /fresh", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) })
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: mux}
	go srv.Serve(limit.Listen(l, 4, 4))
	http.DefaultClient.CloseIdleConnections()
	defer srv.Close()
	base := "http://" + l.Addr().String()
	ids := []invite.Mailbox{mailboxID("1"), mailboxID("2"), mailboxID("3"), mailboxID("4")}
	for i, who := range []string{"a", "b", "c", "d"} {
		r.clock = time.Now()
		if _, err := r.m.open(r.openBody(t, who, ids[i], time.Now().Add(invite.Lifetime))); err != nil {
			t.Fatal(err)
		}
	}
	codes := make(chan int, 4)
	tr := &http.Transport{DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	cl := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	for _, id := range ids {
		go func() {
			res, err := cl.Post(base+"/invite/get", "application/octet-stream", bytes.NewReader(slotBody(id, invite.HostSide, 0, invite.Token{})))
			if err != nil {
				codes <- 0
				return
			}
			res.Body.Close()
			codes <- res.StatusCode
		}()
	}
	for range 2 {
		if c := <-codes; c != http.StatusTooManyRequests {
			t.Fatalf("a read over the wait limit: %d", c)
		}
	}
	start := time.Now()
	res, err := cl.Post(base+"/fresh", "application/octet-stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if d := time.Since(start); res.StatusCode != http.StatusOK || d > time.Second {
		t.Fatalf("/fresh under waiting reads: %d after %v", res.StatusCode, d)
	}
	for range 2 {
		<-codes
	}
}

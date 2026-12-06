package reflex

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/crn4/writ/delegation"
	"github.com/crn4/writ/intro"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
	"golang.zx2c4.com/wireguard/conn"
)

type capture struct {
	conn.Bind
	out [][]byte
	to  []conn.Endpoint
}

func (c *capture) Send(bufs [][]byte, ep conn.Endpoint) error {
	for _, b := range bufs {
		c.out = append(c.out, bytes.Clone(b))
		c.to = append(c.to, ep)
	}
	return nil
}

func (c *capture) ParseEndpoint(s string) (conn.Endpoint, error) {
	a, err := netip.ParseAddrPort(s)
	return &conn.StdNetEndpoint{AddrPort: a}, err
}

func from(s string) conn.Endpoint { return &conn.StdNetEndpoint{AddrPort: ap(s)} }

type clock struct {
	now  time.Time
	mono time.Duration
}

func (c *clock) Now() time.Time { return c.now }

func (c *clock) Since() time.Duration { return c.mono }

func settings(q chan intro.Request, clk *clock) *Admission {
	return &Admission{Queue: q, Rotate: time.Minute, CookieRate: 50, IntroduceRate: 20, Buckets: 256, SourceFloor: 1,
		QueueShare: min(4, cap(q)), Clock: clk.Now, Since: clk.Since}
}

func admittingAt(t *testing.T, queue int, clk *clock) (*Bind, *capture, chan intro.Request) {
	t.Helper()
	c := &capture{}
	b := NewBind(c, 2048)
	q := make(chan intro.Request, queue)
	if err := b.Admit(settings(q, clk)); err != nil {
		t.Fatal(err)
	}
	b.admit.Load().spread = [32]byte{1}
	b.Receiving(true)
	return b, c, q
}

func admitting(t *testing.T, queue int) (*Bind, *capture, chan intro.Request) {
	t.Helper()
	return admittingAt(t, queue, &clock{now: time.Unix(1_800_000_000, 0)})
}

func introduce(t *testing.T, cookie intro.MAC) []byte {
	t.Helper()
	pk, err := sig.GenerateKey(sig.Ed25519, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mk, _ := sig.GenerateKey(sig.Ed25519, rand.Reader)
	pp, mp := pk.Public(), mk.Public()
	pool, _ := op.NewPubKey(sig.Ed25519, pp.AppendBytes(nil))
	member, _ := op.NewPubKey(sig.Ed25519, mp.AppendBytes(nil))
	d := delegation.Delegation{ChainID: chain, Pool: pool, Member: member, WireGuard: [32]byte{1}, NotAfter: 9, TrustHeight: 1}
	if err := d.Sign(&pk, rand.Reader); err != nil {
		t.Fatal(err)
	}
	m, err := intro.AppendIntroduce(nil, &cookie, &intro.Nonce{3}, &d, &mk, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func cookieFor(t *testing.T, b *Bind, c *capture, src string, id op.KeyID) intro.MAC {
	t.Helper()
	n := intro.Nonce{5}
	before := len(c.out)
	hello := intro.AppendHello(nil, &n, &id)
	b.control(hello, from(src))
	if len(c.out) != before+1 {
		t.Fatal("hello not answered")
	}
	got := c.out[len(c.out)-1]
	if len(got) > len(hello) {
		t.Fatalf("cookie %d bytes for a %d-byte hello", len(got), len(hello))
	}
	gn, gid, mac, ok := intro.ParseCookie(got)
	if !ok || gn != n || gid != id || c.to[len(c.to)-1].DstToString() != src {
		t.Fatal("malformed cookie")
	}
	return mac
}

func TestAdmission(t *testing.T) {
	const src = "198.51.100.4:4000"
	for _, c := range []struct {
		name   string
		queued int
		run    func(t *testing.T, b *Bind, c *capture) []byte
	}{
		{"a matching cookie is queued", 1, func(t *testing.T, b *Bind, c *capture) []byte {
			m := introduce(t, intro.MAC{})
			id, _, _ := intro.IntroduceHeader(m)
			m = withCookie(m, cookieFor(t, b, c, src, id))
			b.control(m, from(src))
			return m
		}},
		{"a wrong cookie is dropped", 0, func(t *testing.T, b *Bind, c *capture) []byte {
			b.control(introduce(t, intro.MAC{1}), from(src))
			return nil
		}},
		{"a cookie of another source is dropped", 0, func(t *testing.T, b *Bind, c *capture) []byte {
			m := introduce(t, intro.MAC{})
			id, _, _ := intro.IntroduceHeader(m)
			mac := cookieFor(t, b, c, "198.51.100.4:4001", id)
			m = withCookie(m, mac)
			b.control(m, from(src))
			return nil
		}},
		{"a cookie of another member key is dropped", 0, func(t *testing.T, b *Bind, c *capture) []byte {
			m := introduce(t, intro.MAC{})
			mac := cookieFor(t, b, c, src, op.KeyID{9})
			b.control(withCookie(m, mac), from(src))
			return nil
		}},
		{"a leave with a cookie is queued", 1, func(t *testing.T, b *Bind, c *capture) []byte {
			mk, _ := sig.GenerateKey(sig.Ed25519, rand.Reader)
			l, _ := intro.AppendLeave(nil, &intro.MAC{}, &mk, rand.Reader)
			id, _, _ := intro.LeaveHeader(l)
			mac := cookieFor(t, b, c, src, id)
			l, _ = intro.AppendLeave(nil, &mac, &mk, rand.Reader)
			b.control(l, from(src))
			return l
		}},
		{"a leave without a cookie is dropped", 0, func(t *testing.T, b *Bind, c *capture) []byte {
			mk, _ := sig.GenerateKey(sig.Ed25519, rand.Reader)
			l, _ := intro.AppendLeave(nil, &intro.MAC{}, &mk, rand.Reader)
			b.control(l, from(src))
			return nil
		}},
		{"the body is not parsed before the queue", 1, func(t *testing.T, b *Bind, c *capture) []byte {
			m := make([]byte, intro.MinIntroduce)
			copy(m, "WPIN")
			id, _, _ := intro.IntroduceHeader(m)
			m = withCookie(m, cookieFor(t, b, c, src, id))
			b.control(m, from(src))
			return m
		}},
		{"a cut introduce is dropped before its cookie", 0, func(t *testing.T, b *Bind, c *capture) []byte {
			m := introduce(t, intro.MAC{})
			id, _, _ := intro.IntroduceHeader(m)
			m = withCookie(m, cookieFor(t, b, c, src, id))
			b.control(m[:intro.MinIntroduce-1], from(src))
			return nil
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			b, cp, q := admitting(t, 4)
			want := c.run(t, b, cp)
			if len(q) != c.queued {
				t.Fatalf("%d queued, want %d", len(q), c.queued)
			}
			if c.queued == 1 {
				r := <-q
				if !bytes.Equal(r.Bytes(), want) || r.From != ap(src) {
					t.Fatalf("queued %x from %v", r.Bytes(), r.From)
				}
			}
		})
	}
}

func withCookie(m []byte, mac intro.MAC) []byte {
	m = bytes.Clone(m)
	copy(m[intro.MagicSize+op.KeyIDSize:], mac[:])
	return m
}

func TestQueuedIsACopy(t *testing.T) {
	b, c, q := admitting(t, 1)
	m := introduce(t, intro.MAC{})
	id, _, _ := intro.IntroduceHeader(m)
	m = withCookie(m, cookieFor(t, b, c, "192.0.2.9:1", id))
	keep := bytes.Clone(m)
	b.control(m, from("192.0.2.9:1"))
	clear(m)
	r := <-q
	if !bytes.Equal(r.Bytes(), keep) {
		t.Fatal("the queued request aliases the receive buffer")
	}
}

func TestQueueFullDrops(t *testing.T) {
	b, c, q := admitting(t, 1)
	m := introduce(t, intro.MAC{})
	id, _, _ := intro.IntroduceHeader(m)
	m = withCookie(m, cookieFor(t, b, c, "192.0.2.9:1", id))
	notified := 0
	b.admit.Load().Notify = func() { notified++ }
	for range 3 {
		b.control(m, from("192.0.2.9:1"))
	}
	if len(q) != 1 || notified != 1 {
		t.Fatalf("%d queued, %d notifications", len(q), notified)
	}
	r := <-q
	r.Release()
	b.control(m, from("192.0.2.9:1"))
	if len(q) != 1 {
		t.Fatal("a taken request still holds its source's share")
	}
}

func TestCookieIsHMAC(t *testing.T) {
	key := [32]byte{1, 2, 3}
	src, id := ap("[2001:db8::7]:51820"), op.KeyID{9}
	var got intro.MAC
	cookie(&key, src, &id, &got)
	h := hmac.New(sha256.New, key[:])
	a := src.Addr().As16()
	h.Write(a[:])
	h.Write([]byte{byte(src.Port() >> 8), byte(src.Port())})
	h.Write(id[:])
	if want := h.Sum(nil); !bytes.Equal(got[:], want[:16]) {
		t.Fatalf("cookie %x, HMAC %x", got, want[:16])
	}
	other := ap("[::ffff:192.0.2.1]:7")
	var mapped, plain intro.MAC
	cookie(&key, other, &id, &mapped)
	cookie(&key, ap("192.0.2.1:7"), &id, &plain)
	if mapped != plain {
		t.Fatal("a mapped source has another cookie")
	}
}

func TestCookieRotation(t *testing.T) {
	clk := &clock{now: time.Unix(1_000_000, 0)}
	b, _, _ := admittingAt(t, 4, clk)
	ad := b.admit.Load()
	start := clk.now
	src, id := ap("192.0.2.1:7"), op.KeyID{1}
	var mac intro.MAC
	cookie(&ad.keys(start).cur, src, &id, &mac)
	for _, c := range []struct {
		at   time.Duration
		src  netip.AddrPort
		id   op.KeyID
		want bool
	}{
		{0, src, id, true},
		{0, ap("192.0.2.1:8"), id, false},
		{0, ap("192.0.2.2:7"), id, false},
		{0, src, op.KeyID{2}, false},
		{time.Minute, src, id, true},
		{time.Minute + 59*time.Second, src, id, true},
		{2 * time.Minute, src, id, false},
	} {
		if got := ad.valid(start.Add(c.at), c.src, &c.id, &mac); got != c.want {
			t.Errorf("at %v from %v for %x: %v, want %v", c.at, c.src, c.id[:1], got, c.want)
		}
	}
	quiet, _, _ := admittingAt(t, 4, clk)
	qa := quiet.admit.Load()
	cookie(&qa.keys(start).cur, src, &id, &mac)
	if !qa.valid(start.Add(90*time.Second), src, &id, &mac) {
		t.Fatal("the previous secret is refused")
	}
	fresh, _, _ := admittingAt(t, 4, clk)
	fa := fresh.admit.Load()
	cookie(&fa.keys(start).cur, src, &id, &mac)
	if fa.valid(start.Add(150*time.Second), src, &id, &mac) {
		t.Fatal("a secret unused for two rotations is kept as the previous one")
	}
}

func TestStealth(t *testing.T) {
	b, c, q := admitting(t, 4)
	m := introduce(t, intro.MAC{})
	id, _, _ := intro.IntroduceHeader(m)
	m = withCookie(m, cookieFor(t, b, c, "192.0.2.9:1", id))
	before := b.admit.Load().secret.Load()
	b.Receiving(false)
	n := intro.Nonce{}
	sent := len(c.out)
	mk, _ := sig.GenerateKey(sig.Ed25519, rand.Reader)
	l, _ := intro.AppendLeave(nil, &intro.MAC{}, &mk, rand.Reader)
	for _, p := range [][]byte{intro.AppendHello(nil, &n, &id), m, l} {
		b.control(p, from("192.0.2.9:1"))
	}
	if len(c.out) != sent || len(q) != 0 {
		t.Fatal("a node that admits no pool answered")
	}
	b.Receiving(true)
	if b.admit.Load().secret.Load() != before {
		t.Fatal("toggling replaced the cookie secret")
	}
	b.control(m, from("192.0.2.9:1"))
	if len(q) != 1 {
		t.Fatal("a cookie issued before the toggle is refused")
	}
}

func TestReceiverOff(t *testing.T) {
	b, c, q := admitting(t, 4)
	m := introduce(t, intro.MAC{})
	id, _, _ := intro.IntroduceHeader(m)
	m = withCookie(m, cookieFor(t, b, c, "192.0.2.9:1", id))
	if err := b.Admit(nil); err != nil {
		t.Fatal(err)
	}
	b.Receiving(true)
	n := intro.Nonce{}
	sent := len(c.out)
	b.control(intro.AppendHello(nil, &n, &id), from("192.0.2.9:1"))
	b.control(m, from("192.0.2.9:1"))
	if len(c.out) != sent || len(q) != 0 {
		t.Fatal("a node that is no receiver answered")
	}
	for name, a := range map[string]*Admission{
		"no queue":       {Rotate: time.Minute, CookieRate: 1, IntroduceRate: 1, Buckets: 1, SourceFloor: 1, QueueShare: 1},
		"no buckets":     {Queue: make(chan intro.Request, 1), Rotate: time.Minute, CookieRate: 1, IntroduceRate: 1, SourceFloor: 1, QueueShare: 1},
		"no floor":       {Queue: make(chan intro.Request, 1), Rotate: time.Minute, CookieRate: 1, IntroduceRate: 1, Buckets: 1, QueueShare: 1},
		"share too wide": {Queue: make(chan intro.Request, 1), Rotate: time.Minute, CookieRate: 1, IntroduceRate: 1, Buckets: 1, SourceFloor: 1, QueueShare: 2},
	} {
		if NewBind(&capture{}, 2048).Admit(a) == nil {
			t.Errorf("admission with %s", name)
		}
	}
}

func (c *clock) step(d time.Duration) { c.now, c.mono = c.now.Add(d), c.mono+d }

func spoofed(i int) string {
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)}), 4000).String()
}

func TestSpoofedHelloFlood(t *testing.T) {
	clk := &clock{now: time.Unix(1_800_000_000, 0)}
	b, c, _ := admittingAt(t, 16, clk)
	legit, id, n := "203.0.113.5:51820", op.KeyID{7}, intro.Nonce{}
	got, flood := 0, 0
	for i := range 200 {
		b.control(intro.AppendHello(nil, &n, &op.KeyID{byte(i)}), from(spoofed(60000+i)))
	}
	if b.admit.Load().hellos.all.take(int64(clk.mono), &b.admit.Load().hellos.rate) {
		t.Fatal("the burst did not drain the global rate")
	}
	for sec := range 10 {
		for i := range 51 {
			b.control(intro.AppendHello(nil, &n, &op.KeyID{byte(i)}), from(spoofed(sec*51+i)))
			flood++
			clk.step(time.Second / 52)
		}
		before := len(c.out)
		b.control(intro.AppendHello(nil, &n, &id), from(legit))
		if len(c.out) > before && c.to[len(c.to)-1].DstToString() == legit {
			got++
		}
		clk.step(time.Second / 52)
	}
	if got < 9 {
		t.Fatalf("a legit source got %d cookies in 10 s against %d spoofed hellos", got, flood)
	}
}

func TestFloodingSourceLeavesRoom(t *testing.T) {
	clk := &clock{now: time.Unix(1_800_000_000, 0)}
	b, c, q := admittingAt(t, 16, clk)
	flooder, legit := "198.51.100.66:4000", "203.0.113.5:51820"
	garbage := make([]byte, intro.MinIntroduce)
	copy(garbage, "WPIN")
	gid, _, _ := intro.IntroduceHeader(garbage)
	garbage = withCookie(garbage, cookieFor(t, b, c, flooder, gid))
	m := introduce(t, intro.MAC{})
	id, _, _ := intro.IntroduceHeader(m)
	m = withCookie(m, cookieFor(t, b, c, legit, id))
	queued := 0
	for range 40 {
		b.control(garbage, from(flooder))
	}
	for len(q) > 0 {
		r := <-q
		r.Release()
	}
	for sec := range 5 {
		for range 21 {
			b.control(garbage, from(flooder))
			clk.step(time.Second / 22)
		}
		if sec == 4 {
			b.control(m, from(legit))
		}
		clk.step(time.Second / 22)
	}
	found := false
	for len(q) > 0 {
		r := <-q
		if r.From == ap(legit) && bytes.Equal(r.Bytes(), m) {
			found = true
		}
		queued++
	}
	if !found || queued > 4+1 {
		t.Fatalf("legit queued %v, %d requests in the queue", found, queued)
	}
}

func TestOneSourceHelloBurst(t *testing.T) {
	clk := &clock{now: time.Unix(1_800_000_000, 0)}
	b, c, _ := admittingAt(t, 16, clk)
	ad := b.admit.Load()
	n := intro.Nonce{}
	answered := 0
	for range 200 {
		before := len(c.out)
		b.control(intro.AppendHello(nil, &n, &op.KeyID{1}), from("198.51.100.66:4000"))
		answered += len(c.out) - before
	}
	if answered != 51 {
		t.Fatalf("one source got %d cookies at once, the global burst 50 and its floor 1", answered)
	}
	if ad.bucket(ap("[2001:db8:1:2::1]:1")) != ad.bucket(ap("[2001:db8:1:ffff:ffff::9]:2")) || ad.bucket(ap("192.0.2.1:1")) != ad.bucket(ap("192.0.2.1:2")) {
		t.Fatal("a /48 or one IPv4 address spans buckets")
	}
	if ad.bucket(ap("[2001:db8:1::1]:1")) == ad.bucket(ap("[2001:db8:2::1]:1")) {
		t.Fatal("two /48 share a bucket for this key")
	}
	before := len(c.out)
	b.control(intro.AppendHello(nil, &n, &op.KeyID{1}), from("203.0.113.9:1"))
	if len(c.out) != before+1 {
		t.Fatal("another source starved by one source's burst")
	}
}

func TestIntroductionNotRelay(t *testing.T) {
	b, c, q := admitting(t, 4)
	got := make(chan []byte, 1)
	b.exchanges = []*exchange{{from: ap("192.0.2.9:1"), match: func([]byte) bool { return true }, got: got}}
	b.exchanging.Add(1)
	for _, magic := range []string{"WPHL", "WPIN", "WPLV"} {
		m := make([]byte, 64)
		copy(m, magic)
		b.control(m, from("192.0.2.9:1"))
	}
	if len(got) != 0 || len(c.out) != 0 || len(q) != 0 {
		t.Fatal("a 64-byte introduction packet took the relay branch")
	}
	n, id, mac := intro.Nonce{1}, op.KeyID{2}, intro.MAC{3}
	b.control(intro.AppendCookie(nil, &n, &id, &mac), from("192.0.2.9:1"))
	if len(got) != 1 {
		t.Fatal("a cookie did not reach the exchange waiting for it")
	}
}

func TestHelloOverUDP(t *testing.T) {
	o := open(t)
	q := make(chan intro.Request, 4)
	if err := o.b.Admit(settings(q, &clock{now: time.Now()})); err != nil {
		t.Fatal(err)
	}
	o.b.admit.Load().Clock = time.Now
	o.b.Receiving(true)
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	to := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), o.port)
	n, id := intro.Nonce{3}, op.KeyID{4}
	c.WriteToUDPAddrPort(intro.AppendHello(nil, &n, &id), to)
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 256)
	k, _, err := c.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatal(err)
	}
	if _, gid, _, ok := intro.ParseCookie(buf[:k]); !ok || gid != id {
		t.Fatalf("answer %x", buf[:k])
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	select {
	case m := <-o.got:
		t.Fatalf("a hello reached WireGuard: %x", m)
	case <-ctx.Done():
	}
}

func invalidFlood() (*Bind, [][]byte, []int, []conn.Endpoint) {
	bd := NewBind(&capture{}, 2048)
	bd.Admit(settings(make(chan intro.Request, 1), &clock{now: time.Now()}))
	bd.admit.Load().Clock = time.Now
	bd.Receiving(true)
	msgs := make([][]byte, 128)
	for i := range msgs {
		msgs[i] = make([]byte, intro.MinIntroduce)
		copy(msgs[i], "WPIN")
	}
	bufs, sizes, eps := frames(msgs...)
	return bd, bufs, sizes, eps
}

func TestInvalidIntroducesNoAllocs(t *testing.T) {
	bd, bufs, sizes, eps := invalidFlood()
	f := bd.wrap(func(_ [][]byte, s []int, _ []conn.Endpoint) (int, error) {
		for i := range s {
			s[i] = intro.MinIntroduce
		}
		return len(bufs), nil
	})
	if a := testing.AllocsPerRun(50, func() { f(bufs, sizes, eps) }); a != 0 {
		t.Fatalf("%v allocations per batch of introduces with a wrong cookie", a)
	}
}

func BenchmarkWrapWithIntroductions(b *testing.B) {
	bd := NewBind(&capture{}, 2048)
	bd.Admit(settings(make(chan intro.Request, 1), &clock{now: time.Now()}))
	bd.admit.Load().Clock = time.Now
	bd.Receiving(true)
	msgs := make([][]byte, 128)
	for i := range msgs {
		msgs[i] = make([]byte, 1420)
		msgs[i][0] = 4
	}
	m := make([]byte, intro.MinIntroduce)
	copy(m, "WPIN")
	msgs[0] = m
	bufs, sizes, eps := frames(msgs...)
	f := bd.wrap(func(_ [][]byte, _ []int, _ []conn.Endpoint) (int, error) { return len(bufs), nil })
	b.ReportAllocs()
	for b.Loop() {
		sizes[0] = len(m)
		copy(bufs[0], m)
		f(bufs, sizes, eps)
	}
}

func BenchmarkInvalidIntroduceFlood(b *testing.B) {
	bd, _, _, _ := invalidFlood()
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		msgs := make([][]byte, 128)
		for i := range msgs {
			msgs[i] = make([]byte, intro.MinIntroduce)
			copy(msgs[i], "WPIN")
		}
		bufs, sizes, eps := frames(msgs...)
		f := bd.wrap(func(_ [][]byte, s []int, _ []conn.Endpoint) (int, error) {
			for i := range s {
				s[i] = intro.MinIntroduce
			}
			return len(bufs), nil
		})
		for pb.Next() {
			f(bufs, sizes, eps)
		}
	})
}

func TestRotationIsOnce(t *testing.T) {
	clk := &clock{now: time.Unix(1_800_000_000, 0)}
	b, _, _ := admittingAt(t, 4, clk)
	ad := b.admit.Load()
	later := clk.now.Add(time.Minute)
	got := make([]*secrets, 64)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range got {
		wg.Go(func() {
			<-start
			got[i] = ad.keys(later)
		})
	}
	close(start)
	wg.Wait()
	for _, s := range got {
		if s != ad.secret.Load() {
			t.Fatal("concurrent receivers rotated to different secrets")
		}
	}
}

func TestIntroduceRates(t *testing.T) {
	b, c, q := admitting(t, 64)
	m := introduce(t, intro.MAC{})
	id, _, _ := intro.IntroduceHeader(m)
	m = withCookie(m, cookieFor(t, b, c, "192.0.2.9:1", id))
	for range 40 {
		b.control(withCookie(m, intro.MAC{7}), from("192.0.2.9:1"))
	}
	b.control(m, from("192.0.2.9:1"))
	if len(q) != 1 {
		t.Fatal("introduces with a wrong cookie spent the source's tokens")
	}
	first := <-q
	first.Release()
	queued := 1
	for range 40 {
		b.control(m, from("192.0.2.9:1"))
		for len(q) > 0 {
			r := <-q
			r.Release()
			queued++
		}
	}
	if queued != 20 {
		t.Fatalf("%d introduces from one source at once, its share is 20", queued)
	}
	other := introduce(t, intro.MAC{})
	oid, _, _ := intro.IntroduceHeader(other)
	other = withCookie(other, cookieFor(t, b, c, "198.51.100.7:1", oid))
	b.control(other, from("198.51.100.7:1"))
	if len(q) != 1 {
		t.Fatal("another source got no floor after one source spent the global rate")
	}
}

func TestQueueShareReturnsOnDrop(t *testing.T) {
	clk := &clock{now: time.Unix(1_800_000_000, 0)}
	c := &capture{}
	b := NewBind(c, 2048)
	q := make(chan intro.Request, 2)
	a := settings(q, clk)
	a.QueueShare = 1
	if err := b.Admit(a); err != nil {
		t.Fatal(err)
	}
	b.admit.Load().spread = [32]byte{1}
	b.Receiving(true)
	m := introduce(t, intro.MAC{})
	id, _, _ := intro.IntroduceHeader(m)
	sources := []string{"192.0.2.1:1", "192.0.2.2:1", "192.0.2.3:1"}
	ad := b.admit.Load()
	if ad.bucket(ap(sources[0])) == ad.bucket(ap(sources[2])) || ad.bucket(ap(sources[1])) == ad.bucket(ap(sources[2])) {
		t.Fatal("buckets collide")
	}
	signed := make([][]byte, len(sources))
	for i, s := range sources {
		signed[i] = withCookie(m, cookieFor(t, b, c, s, id))
		b.control(signed[i], from(s))
	}
	for len(q) > 0 {
		r := <-q
		r.Release()
	}
	b.control(signed[2], from(sources[2]))
	if len(q) != 1 {
		t.Fatal("a request dropped on a full queue kept its source's share")
	}
}

func TestWallClockStepBack(t *testing.T) {
	clk := &clock{now: time.Unix(1_800_000_000, 0)}
	b, c, q := admittingAt(t, 4, clk)
	m := introduce(t, intro.MAC{})
	id, _, _ := intro.IntroduceHeader(m)
	m = withCookie(m, cookieFor(t, b, c, "192.0.2.9:1", id))
	clk.now = clk.now.Add(-time.Hour)
	clk.mono += time.Second
	n := intro.Nonce{}
	before := len(c.out)
	b.control(intro.AppendHello(nil, &n, &id), from("192.0.2.9:1"))
	b.control(m, from("192.0.2.9:1"))
	if len(c.out) != before+1 || len(q) != 1 {
		t.Fatal("a wall clock stepped back silenced the node")
	}
}

func TestWallClockStepForward(t *testing.T) {
	answered := func(jump time.Duration) int {
		clk := &clock{now: time.Unix(1_800_000_000, 0)}
		b, c, _ := admittingAt(t, 4, clk)
		n := intro.Nonce{}
		for i := range 200 {
			b.control(intro.AppendHello(nil, &n, &op.KeyID{byte(i)}), from(spoofed(60000+i)))
		}
		clk.now = clk.now.Add(jump)
		before := len(c.out)
		for i := range 200 {
			b.control(intro.AppendHello(nil, &n, &op.KeyID{byte(i)}), from(spoofed(60000+i)))
		}
		return len(c.out) - before
	}
	if still, jumped := answered(0), answered(time.Hour); jumped != still {
		t.Fatalf("a wall clock stepped forward changed the rate: %d cookies, %d without the step", jumped, still)
	}
}

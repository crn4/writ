package reflex

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"crypto/rand"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/probe"
	"github.com/crn4/writ/sig"
)

func (n *node) pub() sig.PublicKey { return n.key.Public() }

func (n *node) pinger(to op.KeyID, signer *sig.PrivateKey, chainID []byte) func(probe.Nonce) ([]byte, error) {
	return n.pingerAt(to, signer, chainID, time.Now())
}

func (n *node) pingerAt(to op.KeyID, signer *sig.PrivateKey, chainID []byte, at time.Time) func(probe.Nonce) ([]byte, error) {
	return func(nonce probe.Nonce) ([]byte, error) {
		p := probe.Ping{From: n.id, To: to, Time: uint64(at.Unix()), Nonce: nonce}
		if err := p.Sign(signer, chainID, rand.Reader); err != nil {
			return nil, err
		}
		return p.Append(nil), nil
	}
}

func (n *node) addr() netip.AddrPort {
	return netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), n.port)
}

func pings(t *testing.T, from *node, to netip.AddrPort, f func(probe.Nonce) ([]byte, error)) bool {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	got, ok := from.b.Ping(ctx, []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:9"), to}, f)
	if ok && got != to {
		t.Fatalf("pong from %v, pinged %v", got, to)
	}
	return ok
}

func TestPing(t *testing.T) {
	a, b, c := newNode(t), newNode(t), newNode(t)
	if pings(t, a, b.addr(), a.pinger(b.id, &a.key, chain)) {
		t.Fatal("answered before knowing its peers")
	}
	b.b.SetPeers(&Peers{Self: b.id, ChainID: chain, Keys: map[op.KeyID]sig.PublicKey{a.id: a.pub()}, Window: time.Minute, Now: time.Now})
	if pings(t, a, b.addr(), a.pinger(b.id, &a.key, chain)) {
		t.Fatal("answered without a pong rate")
	}
	b.b.SetPongRate(3)
	if !pings(t, a, b.addr(), a.pinger(b.id, &a.key, chain)) {
		t.Fatal("a peer's ping not answered")
	}
	for name, f := range map[string]func(probe.Nonce) ([]byte, error){
		"stranger":     c.pinger(b.id, &c.key, chain),
		"other target": a.pinger(c.id, &a.key, chain),
		"forged":       a.pinger(b.id, &c.key, chain),
		"other chain":  a.pinger(b.id, &a.key, []byte("writ-other")),
		"old":          a.pingerAt(b.id, &a.key, chain, time.Now().Add(-2*time.Minute)),
		"future":       a.pingerAt(b.id, &a.key, chain, time.Now().Add(2*time.Minute)),
	} {
		if pings(t, a, b.addr(), f) {
			t.Fatalf("%s ping answered", name)
		}
	}
	b.b.SetPongRate(1)
	b.b.pong.mu.Lock()
	b.b.pong.tokens, b.b.pong.last = 0, time.Now()
	b.b.pong.mu.Unlock()
	if pings(t, a, b.addr(), a.pinger(b.id, &a.key, chain)) {
		t.Fatal("answered above the pong rate")
	}
}

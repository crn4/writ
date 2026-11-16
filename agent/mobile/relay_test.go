package mobile

import (
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/relay"
)

func TestNextRelayRetargetsGateways(t *testing.T) {
	a, b := netip.MustParseAddrPort("192.0.2.1:26662"), netip.MustParseAddrPort("192.0.2.2:26662")
	c := &Core{applied: &sync.Mutex{}, ends: &endpoints{}}
	list := []netip.AddrPort{a, b}
	c.relayList.Store(&list)
	node := op.KeyID{7}
	gws := []gatewayPeer{{node: node, target: relay.Target(a, &node)}}
	c.ends.gateways.Store(&gws)
	if c.relay() != a {
		t.Fatalf("first relay %v", c.relay())
	}
	c.nextRelay()
	if got := c.ends.relayed(); c.relay() != b || len(got) != 1 || got[0].target != relay.Target(b, &node) || gws[0].target != relay.Target(a, &node) {
		t.Fatalf("after a switch: %v %+v", c.relay(), got)
	}
	c.nextRelay()
	if c.relay() != a || c.ends.relayed()[0].target != relay.Target(a, &node) {
		t.Fatalf("back to the first: %v", c.relay())
	}
	if (&Core{}).relay().IsValid() {
		t.Fatal("a relay without a list")
	}
}

func TestRelayBackoff(t *testing.T) {
	const retry, most = time.Second, 80 * time.Second
	var b relayBackoff
	type step struct {
		delay time.Duration
		next  bool
	}
	want := []step{{1 * time.Second, false}, {2 * time.Second, false}, {0, true}, {4 * time.Second, false}, {8 * time.Second, false}, {0, true},
		{16 * time.Second, false}, {32 * time.Second, false}, {0, true}, {64 * time.Second, false}, {80 * time.Second, false}, {0, true}, {80 * time.Second, false}}
	for i, w := range want {
		if d, next := b.fail(3, 4, retry, most); d != w.delay || next != w.next {
			t.Fatalf("failure %d: %v %v, want %v %v", i+1, d, next, w.delay, w.next)
		}
	}
	b.ok()
	if d, next := b.fail(3, 4, retry, most); d != retry || next {
		t.Fatalf("after a registration: %v %v", d, next)
	}
	var one relayBackoff
	for i := range 6 {
		if _, next := one.fail(3, 1, retry, most); next {
			t.Fatalf("failure %d with one relay switched", i+1)
		}
	}
	if one.wait != 32*time.Second {
		t.Fatalf("one relay waits %v", one.wait)
	}
}

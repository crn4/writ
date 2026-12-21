package tunnel

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestReplayedInitiationDoesNotSteerTheFirstEndpoint(t *testing.T) {
	e1, e2 := ends{}, ends{}
	cfg := Config{Keepalive: 7, Retry: 100 * time.Millisecond}
	me, n2 := newNodeWith(t, cfg, 1, newFilter(t), e1), newNodeWith(t, cfg, 2, newFilter(t), e2)
	pol := policy{{1, 2, tcp, 22}: true, {2, 1, tcp, 22}: true}
	if err := me.tun.Apply(plan(me, n2), pol); err != nil {
		t.Fatal(err)
	}
	if err := n2.tun.Apply(plan(n2, me), pol); err != nil {
		t.Fatal(err)
	}
	serve(t, n2, 22)
	capture, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	defer capture.Close()
	if err := n2.tun.SetEndpoint(&me.pub, capture.LocalAddr().String()); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	capture.SetReadDeadline(time.Now().Add(3 * time.Second))
	var init []byte
	for init == nil {
		n, _, err := capture.ReadFromUDPAddrPort(buf)
		if err != nil {
			t.Fatal("no initiation captured:", err)
		}
		if n == 148 && buf[0] == 1 {
			init = append([]byte(nil), buf[:n]...)
		}
	}
	attacker, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	defer attacker.Close()
	if _, err := attacker.WriteToUDPAddrPort(init, e1[me.pub]); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for handshake(t, me, n2.pub).Endpoint == "" {
		if time.Now().After(deadline) {
			t.Fatal("the replayed initiation was not consumed")
		}
		time.Sleep(10 * time.Millisecond)
	}
	live := []time.Time{{}}
	if err := me.tun.SetEndpoints([]Endpoint{{WireGuard: n2.pub, Addr: e2[n2.pub].String()}}, live); err != nil {
		t.Fatal(err)
	}
	if !live[0].IsZero() {
		t.Error("a replayed initiation is reported as a live session")
	}
	if after := handshake(t, me, n2.pub); after.Endpoint != e2[n2.pub].String() {
		t.Errorf("the first endpoint kept the address of a replayed initiation: %s, want %s", after.Endpoint, e2[n2.pub])
	}
	if !connects(me, n2, 22, 3*time.Second) {
		t.Errorf("no flow to the peer within 3 s after its first endpoint")
	}
}

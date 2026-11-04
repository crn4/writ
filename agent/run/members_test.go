package run

import (
	"crypto/rand"
	"log/slog"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/members"
	"github.com/crn4/writ/intro"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
	"golang.zx2c4.com/wireguard/conn"
)

func TestNewMembers(t *testing.T) {
	k, err := sig.GenerateKey(sig.Ed25519, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	deps := members.Deps{Now: time.Now, Wall: time.Now, Node: &k, Send: func(netip.AddrPort, []byte) {},
		Activity: func(d []members.Activity) []members.Activity { return d }, Log: slog.New(slog.DiscardHandler)}
	pc := config.Default().Pool
	var told []bool
	reg, adm, err := newMembers(&pc, deps, func(on bool) { told = append(told, on) })
	if err != nil || reg == nil || adm == nil || adm.Queue != reg.Queue() || adm.Rotate != 2*time.Minute || adm.CookieRate != pc.CookieRate ||
		adm.IntroduceRate != pc.IntroduceRate || adm.Buckets != pc.Buckets || adm.SourceFloor != pc.SourceFloor || adm.QueueShare != pc.QueueShare {
		t.Fatalf("receiver: %v %+v %v", reg, adm, err)
	}
	reg.Clear()
	if !slices.Equal(told, []bool{false}) {
		t.Fatalf("a stale registry told the bind %v", told)
	}
	pc.Receiver = false
	if reg, adm, err := newMembers(&pc, deps, func(bool) { t.Fatal("told") }); reg != nil || adm != nil || err != nil {
		t.Fatalf("a node that is no receiver admits: %v %+v %v", reg, adm, err)
	}
}

type heard struct {
	conn.Bind
	in   [][]byte
	sent [][]byte
}

func (h *heard) Open(uint16) ([]conn.ReceiveFunc, uint16, error) {
	return []conn.ReceiveFunc{func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n := copy(bufs[0], h.in[0])
		h.in = h.in[1:]
		sizes[0], eps[0] = n, &conn.StdNetEndpoint{AddrPort: netip.MustParseAddrPort("192.0.2.1:4000")}
		return 1, nil
	}}, 51820, nil
}

func (h *heard) Send(bufs [][]byte, _ conn.Endpoint) error {
	h.sent = append(h.sent, bufs...)
	return nil
}

func (h *heard) ParseEndpoint(s string) (conn.Endpoint, error) {
	a, err := netip.ParseAddrPort(s)
	return &conn.StdNetEndpoint{AddrPort: a}, err
}

func TestMemberBindSilent(t *testing.T) {
	n, id := intro.Nonce{1}, op.KeyID{2}
	h := &heard{in: [][]byte{intro.AppendHello(nil, &n, &id)}}
	b := memberBind(h, 1280)
	fns, _, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	bufs, sizes, eps := [][]byte{make([]byte, 2048)}, []int{0}, []conn.Endpoint{nil}
	if got, err := fns[0](bufs, sizes, eps); err != nil || got != 0 {
		t.Fatalf("a hello reached WireGuard: %d %v", got, err)
	}
	if len(h.sent) != 0 {
		t.Fatalf("a pool member answered a hello: %x", h.sent)
	}
}

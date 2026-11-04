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
	"github.com/crn4/writ/sig"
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

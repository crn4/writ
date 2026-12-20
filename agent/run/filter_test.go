package run

import (
	"testing"
	"time"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/nodeplan"
)

func TestNewFilterTakesTheConfig(t *testing.T) {
	fc := config.Default().Filter
	fc.Capacity, fc.PerPeer, fc.IdleTCP, fc.IdleTCPClosed = 1024, 32, config.Duration(time.Hour), config.Duration(7*time.Second)
	f, err := newFilter(&fc)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := f.Config(), nodeplan.FilterConfig(&fc); got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

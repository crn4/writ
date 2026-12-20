package mobile

import (
	"testing"
	"time"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/nodeplan"
)

func TestNewFilterTakesTheSettings(t *testing.T) {
	s := DefaultSettings()
	s.Filter.Capacity, s.Filter.PerPeer, s.Filter.IdleTCP, s.Filter.IdleTCPClosed = 1024, 32, config.Duration(time.Hour), config.Duration(7*time.Second)
	f, err := newFilter(&s)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := f.Config(), nodeplan.FilterConfig(&s.Filter); got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

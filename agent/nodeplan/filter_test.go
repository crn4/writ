package nodeplan

import (
	"testing"
	"time"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/filter"
)

func TestFilterConfig(t *testing.T) {
	for _, c := range []struct {
		name string
		in   config.Filter
		want filter.Config
	}{
		{"every field its own value",
			config.Filter{Capacity: 1, PerPeer: 2, IdleTCP: config.Duration(3), IdleTCPClosed: config.Duration(4), IdleUDP: config.Duration(5), IdleICMP: config.Duration(6), Frags: 7, FragPeer: 8, FragIdle: config.Duration(9)},
			filter.Config{Capacity: 1, PerPeer: 2, IdleTCP: 3, IdleTCPClosed: 4, IdleUDP: 5, IdleICMP: 6, Fragments: 7, FragPeer: 8, FragIdle: 9}},
		{"the defaults", config.Default().Filter,
			filter.Config{Capacity: 1 << 16, PerPeer: 1 << 12, IdleTCP: 2 * time.Hour, IdleTCPClosed: 2 * time.Minute, IdleUDP: 3 * time.Minute, IdleICMP: 30 * time.Second, Fragments: 1024, FragPeer: 64, FragIdle: 5 * time.Second}},
	} {
		if got := FilterConfig(&c.in); got != c.want {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
		}
	}
}

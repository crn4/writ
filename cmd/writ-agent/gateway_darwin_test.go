package main

import (
	"testing"

	"github.com/crn4/writ/agent/clientroute"
)

func TestGatewayStoppedDropsTheGatewayRulesOnlyWhenRestored(t *testing.T) {
	for _, c := range []struct {
		restored, kept bool
	}{{true, false}, {false, true}} {
		var applied []clientroute.Config
		rt := &parentRoutes{known: true, cfg: clientroute.Config{Gateway: true}, want: clientroute.Want{Link: 7},
			kernel: func(cf *clientroute.Config, w *clientroute.Want) error {
				if w.Link != 0 {
					t.Fatalf("restored %v: the anchor still names the tunnel", c.restored)
				}
				applied = append(applied, *cf)
				return nil
			}}
		gatewayStopped(rt, c.restored)
		if len(applied) != 1 || applied[0].Gateway != c.kept {
			t.Fatalf("restored %v: applied %+v", c.restored, applied)
		}
	}
}

package relayd

import (
	"context"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/anchor/anchortest"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/gate"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/op"
)

func openRelay(t *testing.T, cfg config.Relay) *Relay {
	t.Helper()
	r, err := Open(context.Background(), cfg, slog.New(recorder{r: &recorded{}}))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func runRelay(t *testing.T, r *Relay) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	stopped := false
	stop := func() {
		if !stopped {
			stopped = true
			cancel()
			<-done
		}
	}
	t.Cleanup(stop)
	return stop
}

func TestRelayAfterAnAnchorRemoval(t *testing.T) {
	if testing.Short() {
		t.Skip("runs CometBFT nodes")
	}
	for _, reboot := range []bool{false, true} {
		t.Run(fmt.Sprintf("reboot %v", reboot), func(t *testing.T) {
			c := anchortest.New(t, anchorBin, 3)
			for i := range 3 {
				c.WaitHeight(i, 1)
			}
			c.WaitTime(0, c.Upgrade(0, 1, 1))
			gb, err := genesis.Marshal(&c.G)
			if err != nil {
				t.Fatal(err)
			}
			gen := filepath.Join(t.TempDir(), "genesis.json")
			if err := os.WriteFile(gen, gb, 0o600); err != nil {
				t.Fatal(err)
			}
			cfg := config.DefaultRelay()
			cfg.Dir, cfg.Genesis = t.TempDir(), gen
			for i := range 3 {
				cfg.Anchors = append(cfg.Anchors, config.Anchor{URL: c.URL(i)})
			}
			cfg.Light.TrustHeight, cfg.Light.TrustHash = 1, hex.EncodeToString(c.BlockHash(0, 1))
			cfg.Light.ClockDrift = config.Duration(13 * time.Second)
			cfg.Freshness.Lag, cfg.Freshness.Timeout, cfg.Freshness.Slack = config.Duration(8*time.Second), config.Duration(2*time.Second), config.Duration(12*time.Second)
			cfg.Freshness.Window = config.Duration(time.Hour)
			cfg.Relay.Listen = "127.0.0.1:0"
			if err := cfg.Validate(); err != nil {
				t.Fatal(err)
			}
			r := openRelay(t, cfg)
			stop := runRelay(t, r)
			within(t, 60*time.Second, "fresh with three anchors", func() bool { return r.d.Status().Fresh })
			stop()
			if reboot {
				path := filepath.Join(cfg.Dir, "fresh")
				b, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				s, err := fresh.DecodeRuleState(b)
				if err != nil || !s.Grant.OK {
					t.Fatalf("no grant saved: %v", err)
				}
				other := fresh.BootID{0xee, 0xee}
				s.Boot, s.Ref.Boot, s.Grant.Base.Boot = other, other, other
				if err := os.WriteFile(path, s.Append(nil), 0o600); err != nil {
					t.Fatal(err)
				}
				time.Sleep(time.Duration(cfg.Light.ClockDrift) + 5*time.Second)
			}
			raw, err := hex.DecodeString(c.G.Anchors[2].Validator)
			if err != nil {
				t.Fatal(err)
			}
			rv, err := op.NewValidators(op.ValidatorKey(raw))
			if err != nil {
				t.Fatal(err)
			}
			k := anchortest.Key(t, "someone")
			c.Submit(0, c.Grant(&k, 2))
			o := op.Op{Counter: 3, Kind: op.KindAnchorSet}
			o.Body.AnchorSet = op.AnchorSet{Remove: rv}
			h := c.Submit(0, c.Sign(&o, true))
			c.WaitHeight(0, h+2)
			c.Kill(2)
			client := &http.Client{Transport: &http.Transport{TLSClientConfig: c.TLS()}}
			defer client.CloseIdleConnections()
			for i := range 2 {
				ask := gate.NewHTTP(c.URL(i), client)
				within(t, 60*time.Second, "a pulse above the removal signed without the removed anchor", func() bool {
					var nonce fresh.Nonce
					b, err := ask.Ask(context.Background(), fresh.AppendPulseRequest(nil, &nonce))
					if err != nil {
						return false
					}
					a, err := fresh.DecodeAnswer(b)
					return err == nil && a.Pulse.Height >= uint64(h+2) && len(a.Pulse.Sigs) == 2
				})
			}
			r = openRelay(t, cfg)
			if at := r.src.Height(); at >= uint64(h) {
				t.Fatalf("the relay started at height %d, at or above the removal at %d", at, h)
			}
			runRelay(t, r)
			within(t, 60*time.Second, "fresh after the removal of one anchor of three", func() bool {
				st := r.d.Status()
				return st.Fresh && st.Height >= uint64(h+2)
			})
		})
	}
}

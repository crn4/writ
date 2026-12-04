package relayd

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/anchor/anchortest"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/genesis"
)

func TestUpgradeHoldsTheRelayOnUnknownRules(t *testing.T) {
	if testing.Short() {
		t.Skip("runs CometBFT nodes")
	}
	bin, err := anchortest.BuildTags(t.TempDir(), "../../anchor", "testrules2")
	if err != nil {
		t.Fatal(err)
	}
	c := anchortest.New(t, bin, 1)
	c.WaitHeight(0, 1)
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
	cfg.Anchors = append(cfg.Anchors, config.Anchor{URL: c.URL(0)})
	cfg.Light.TrustHeight, cfg.Light.TrustHash = 1, hex.EncodeToString(c.BlockHash(0, 1))
	cfg.Relay.Listen = "127.0.0.1:0"
	rec := &recorded{}
	r, err := Open(context.Background(), cfg, slog.New(recorder{r: rec}))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	within(t, 60*time.Second, "relay up", r.Up)
	for v := uint64(1); v <= fold.Rules; v++ {
		h := uint64(c.WaitTime(0, c.Upgrade(0, v, v)))
		within(t, 60*time.Second, fmt.Sprintf("relaying past the switch to rules %d", v), func() bool {
			st := r.d.Status()
			if st.Code == "update" {
				t.Fatalf("the relay stopped at rules %d it implements: %s", v, st.Err)
			}
			return st.Height >= h && r.Up()
		})
	}
	c.Upgrade(0, fold.Rules+1, fold.Rules+1)
	within(t, 90*time.Second, "code update", func() bool { return r.d.Status().Code == "update" })
	select {
	case err := <-done:
		t.Fatalf("the relay stopped on unknown rules: %v", err)
	case <-time.After(5 * time.Second):
	}
	if r.Up() {
		t.Fatal("still relaying after T")
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("after cancel: %v", err)
	}
}

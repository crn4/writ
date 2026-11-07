package anchor

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	cmtcfg "github.com/cometbft/cometbft/config"
	"github.com/cometbft/cometbft/libs/log"

	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/params"
)

func TestAnchorWithoutFreshnessKeyRefuses(t *testing.T) {
	root := key(t, "root")
	g := genesis.Genesis{ChainID: chainID, Time: uint64(time.Now().Unix()), Params: params.Default(), Threshold: 1,
		RootKeys: []genesis.Key{genesis.KeyOf(pub(&root))}}
	tn := Testnet{Dir: t.TempDir(), Anchors: 1, Host: "127.0.0.1", BasePort: 41000}
	if err := tn.Generate(&g); err != nil {
		t.Fatal(err)
	}
	if err := tn.Follower(1, &StateSync{RPCServers: []string{tn.RPC(0), tn.RPC(0)}, TrustHeight: 1, TrustHash: "00",
		TrustPeriodSeconds: 60, DiscoverySeconds: 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenNode(tn.Home(1), log.NewNopLogger()); err != nil {
		t.Fatalf("a follower without a freshness key: %v", err)
	}
	if err := os.Remove(filepath.Join(tn.Home(0), FreshnessFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenNode(tn.Home(0), log.NewNopLogger()); err != ErrFreshnessKey {
		t.Fatalf("an anchor without its freshness key: %v", err)
	}
}

func TestTestnetSourceConns(t *testing.T) {
	root := key(t, "root")
	for _, c := range []struct {
		name        string
		sourceConns int
		want        int
	}{
		{"default", 0, 16},
		{"a shared host", 64, 64},
	} {
		g := genesis.Genesis{ChainID: chainID, Time: uint64(time.Now().Unix()), Params: params.Default(), Threshold: 1,
			RootKeys: []genesis.Key{genesis.KeyOf(pub(&root))}}
		tn := Testnet{Dir: t.TempDir(), Anchors: 1, Host: "127.0.0.1", BasePort: 41000, SourceConns: c.sourceConns}
		if err := tn.Generate(&g); err != nil {
			t.Fatal(err)
		}
		cfg, err := LoadNodeConfig(tn.Home(0))
		if err != nil || cfg.ServiceSourceConns != c.want || cfg.ServiceMaxConns != 64 {
			t.Errorf("%s: %d of %d, %v", c.name, cfg.ServiceSourceConns, cfg.ServiceMaxConns, err)
		}
	}
}

func TestRelativeTestnetDirRefused(t *testing.T) {
	g := genesis.Genesis{ChainID: chainID, Time: 1}
	if err := (&Testnet{Dir: "net", Anchors: 1}).Generate(&g); err != ErrConfig {
		t.Fatalf("relative dir: %v", err)
	}
}

func TestHurryEnds(t *testing.T) {
	start := time.Unix(1_800_000_000, 0)
	old, now := start.Add(-time.Hour), start.Add(time.Second)
	for _, c := range []struct {
		name   string
		blocks []time.Time
		slowAt int
	}{
		{"a block with the start time", []time.Time{old, start}, 2},
		{"a block after the start", []time.Time{old, now}, 2},
		{"the clock stepped back: three blocks before the start", []time.Time{old, old, old, old}, 3},
		{"a replay of old blocks", []time.Time{old.Add(-time.Hour), old, old.Add(time.Minute)}, 3},
		{"the first block is current", []time.Time{now}, 1},
	} {
		n := &Node{cfg: DefaultNodeConfig(t.TempDir()), pace: &cmtcfg.ConsensusConfig{CreateEmptyBlocksInterval: 10 * time.Second}}
		n.hurryFrom(start)
		if n.pace.CreateEmptyBlocksInterval != 0 {
			t.Fatalf("%s: not hurried", c.name)
		}
		slowAt := 0
		for i, b := range c.blocks {
			n.finalized(b)
			if slowAt == 0 && n.pace.CreateEmptyBlocksInterval != 0 {
				slowAt = i + 1
			}
		}
		if slowAt != c.slowAt || n.pace.CreateEmptyBlocksInterval != 10*time.Second || n.idle != 0 {
			t.Fatalf("%s: interval back after block %d (want %d), now %v", c.name, slowAt, c.slowAt, n.pace.CreateEmptyBlocksInterval)
		}
	}
}

func TestHurryBlocksConfig(t *testing.T) {
	c := DefaultNodeConfig(t.TempDir())
	if err := c.Validate(); err != nil || c.HurryBlocks != 3 {
		t.Fatalf("default %d %v", c.HurryBlocks, err)
	}
	c.HurryBlocks = 0
	if err := c.Validate(); err != ErrConfig {
		t.Fatalf("no hurry blocks: %v", err)
	}
}

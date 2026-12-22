package anchor

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cometbft/cometbft/libs/log"

	"github.com/crn4/writ/fresh"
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
	if err := tn.Follower(1); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenNode(tn.Home(1), log.NewNopLogger()); err != nil {
		t.Fatalf("a follower without a freshness key: %v", err)
	}
	nd, err := OpenNode(tn.Home(0), log.NewNopLogger())
	if err != nil {
		t.Fatal(err)
	}
	if nd.resp == nil || nd.resp.pulse == nil || nd.resp.pulse.stale != fresh.DefaultLag {
		t.Fatal("the anchor serves pulses without the staleness bound")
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
		{"default", 0, 64},
		{"a smaller share", 32, 32},
	} {
		g := genesis.Genesis{ChainID: chainID, Time: uint64(time.Now().Unix()), Params: params.Default(), Threshold: 1,
			RootKeys: []genesis.Key{genesis.KeyOf(pub(&root))}}
		tn := Testnet{Dir: t.TempDir(), Anchors: 1, Host: "127.0.0.1", BasePort: 41000, SourceConns: c.sourceConns}
		if err := tn.Generate(&g); err != nil {
			t.Fatal(err)
		}
		cfg, err := LoadNodeConfig(tn.Home(0))
		if err != nil || cfg.ServiceSourceConns != c.want || cfg.ServiceMaxConns != DefaultNodeConfig(tn.Home(0)).ServiceMaxConns {
			t.Errorf("%s: %d of %d, %v", c.name, cfg.ServiceSourceConns, cfg.ServiceMaxConns, err)
		}
	}
}

func TestTestnetPublish(t *testing.T) {
	root := key(t, "root")
	for _, c := range []struct {
		name      string
		publishMS int64
		want      int64
	}{
		{"default", 0, DefaultEndpointConfig().PublishIntervalMS},
		{"a shorter window", 750, 750},
	} {
		g := genesis.Genesis{ChainID: chainID, Time: uint64(time.Now().Unix()), Params: params.Default(), Threshold: 1,
			RootKeys: []genesis.Key{genesis.KeyOf(pub(&root))}}
		tn := Testnet{Dir: t.TempDir(), Anchors: 1, Host: "127.0.0.1", BasePort: 41000, PublishMS: c.publishMS}
		if err := tn.Generate(&g); err != nil {
			t.Fatal(err)
		}
		cfg, err := LoadNodeConfig(tn.Home(0))
		if err != nil || cfg.Endpoints.PublishIntervalMS != c.want {
			t.Errorf("%s: publish interval %d ms, want %d, %v", c.name, cfg.Endpoints.PublishIntervalMS, c.want, err)
		}
	}
}

func TestRelativeTestnetDirRefused(t *testing.T) {
	g := genesis.Genesis{ChainID: chainID, Time: 1}
	if err := (&Testnet{Dir: "net", Anchors: 1}).Generate(&g); err != ErrConfig {
		t.Fatalf("relative dir: %v", err)
	}
}

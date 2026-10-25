package anchor

import (
	"os"
	"path/filepath"
	"testing"
	"time"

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

func TestRelativeTestnetDirRefused(t *testing.T) {
	g := genesis.Genesis{ChainID: chainID, Time: 1}
	if err := (&Testnet{Dir: "net", Anchors: 1}).Generate(&g); err != ErrConfig {
		t.Fatalf("relative dir: %v", err)
	}
}

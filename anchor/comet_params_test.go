package anchor

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	dbm "github.com/cometbft/cometbft-db"
	cmtcfg "github.com/cometbft/cometbft/config"
	cmtjson "github.com/cometbft/cometbft/libs/json"
	"github.com/cometbft/cometbft/libs/log"
	"github.com/cometbft/cometbft/node"
	"github.com/cometbft/cometbft/types"

	"github.com/crn4/writ/params"
)

func TestCometParams(t *testing.T) {
	p := cometParams(3)
	if err := p.ValidateBasic(); err != nil {
		t.Fatal(err)
	}
	if p.Evidence.MaxBytes != 0 || p.Evidence.MaxAgeNumBlocks != 1 || p.Evidence.MaxAgeDuration != time.Second || p.Version.App != 3 {
		t.Fatalf("%+v", p.Evidence)
	}
	for _, c := range []struct {
		name string
		p    func() *types.ConsensusParams
		ok   bool
	}{
		{"this release's", func() *types.ConsensusParams { return cometParams(7) }, true},
		{"none", func() *types.ConsensusParams { return nil }, false},
		{"CometBFT's defaults", types.DefaultConsensusParams, false},
		{"evidence allowed", func() *types.ConsensusParams { p := cometParams(7); p.Evidence.MaxBytes = 1 << 20; return p }, false},
		{"an older evidence age", func() *types.ConsensusParams { p := cometParams(7); p.Evidence.MaxAgeNumBlocks = 100000; return p }, false},
		{"another block size", func() *types.ConsensusParams { p := cometParams(7); p.Block.MaxBytes--; return p }, false},
	} {
		if err := ownCometParams(c.p()); c.ok != (err == nil) || err != nil && !errors.Is(err, ErrCometParams) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestGenesisDocsCarryTheParams(t *testing.T) {
	w := newNet(t, 2)
	doc, err := CometGenesis(&w.g)
	if err != nil {
		t.Fatal(err)
	}
	if err := ownCometParams(doc.ConsensusParams); err != nil {
		t.Fatalf("CometGenesis: %v", err)
	}
}

func TestGenesisDocStartsAtTheGenesisRules(t *testing.T) {
	others, ids := otherAnchors(t, 2)
	g := fourGenesis(t, others)
	g.AppVersion = 1
	for i := range g.Anchors {
		g.Anchors[i].Endpoint = fmt.Sprintf("192.0.2.%d:26660/26656/%s", i+1, ids[i])
	}
	doc, err := CometGenesis(&g)
	if err != nil {
		t.Fatal(err)
	}
	if doc.ConsensusParams.Version.App != 1 || ownCometParams(doc.ConsensusParams) != nil {
		t.Fatalf("a genesis at rules 1 gives CometBFT application version %d", doc.ConsensusParams.Version.App)
	}
}

func TestJoinRefusesOtherCometParams(t *testing.T) {
	others, ids := otherAnchors(t, 2)
	g := fourGenesis(t, others)
	g.Params.NetworkPrefix = params.ULA{0xfd, 1, 2, 3, 4, 5}
	home, _, _ := keyedHome(t)
	s := Setup{Join: true, Endpoint: "203.0.113.9:26660", P2P: "tcp://0.0.0.0:26666", Peers: []string{ids[0] + "@192.0.2.1:26656"}, PulsePeers: []string{"https://192.0.2.1:26660"}}
	if _, err := Init(home, &g, &s); err != nil {
		t.Fatal(err)
	}
	cfg := cmtcfg.DefaultConfig()
	cfg.SetRoot(home)
	doc, err := types.GenesisDocFromFile(cfg.GenesisFile())
	if err != nil {
		t.Fatal(err)
	}
	if err := ownCometParams(doc.ConsensusParams); err != nil {
		t.Fatalf("init wrote other parameters: %v", err)
	}
	doc.ConsensusParams.Evidence.MaxAgeNumBlocks = 100000
	if err := doc.SaveAs(cfg.GenesisFile()); err != nil {
		t.Fatal(err)
	}
	_, err = JoinFromSnapshot(context.Background(), home, &g, &JoinFrom{Trust: JoinTrust{Height: 9}, Timeout: time.Second, MaxSnapshot: 1 << 20})
	if !errors.Is(err, ErrCometParams) {
		t.Fatalf("joined with other parameters: %v", err)
	}
	if _, err := LoadNodeConfig(home); err == nil {
		t.Fatal("a refused join kept node.json")
	}
}

func TestOpenNodeRefusesOtherCometParams(t *testing.T) {
	other := cometParams(0)
	other.Evidence.MaxBytes = 1 << 20
	for _, c := range []struct {
		name         string
		stored, file *types.ConsensusParams
	}{
		{"other parameters in the file", cometParams(0), other},
		{"other parameters in the stored state", other, cometParams(0)},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newNet(t, 1)
			tn := Testnet{Dir: t.TempDir(), Anchors: 1, Host: "127.0.0.1", BasePort: 40000, CommitMS: 300, Renewal: 10, SourceConns: 64}
			if err := tn.Generate(&w.g); err != nil {
				t.Fatal(err)
			}
			cfg := cmtcfg.DefaultConfig()
			cfg.SetRoot(tn.Home(0))
			doc, err := types.GenesisDocFromFile(cfg.GenesisFile())
			if err != nil {
				t.Fatal(err)
			}
			stored := *doc
			stored.ConsensusParams = c.stored
			db, err := dbm.NewDB("state", dbm.BackendType(cfg.DBBackend), cfg.DBDir())
			if err != nil {
				t.Fatal(err)
			}
			_, _, err = node.LoadStateFromDBOrGenesisDocProvider(db, func() (*types.GenesisDoc, error) { return &stored, nil })
			db.Close()
			if err != nil {
				t.Fatal(err)
			}
			doc.ConsensusParams = c.file
			if err := doc.SaveAs(cfg.GenesisFile()); err != nil {
				t.Fatal(err)
			}
			if _, err := OpenNode(tn.Home(0), log.NewNopLogger()); !errors.Is(err, ErrCometParams) {
				t.Fatalf("opened: %v", err)
			}
		})
	}
}

func TestCometParamsArePinned(t *testing.T) {
	b, err := cmtjson.Marshal(cometParams(5))
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"block":{"max_bytes":"22020096","max_gas":"-1"},"evidence":{"max_age_num_blocks":"1","max_age_duration":"1000000000","max_bytes":"0"},"validator":{"pub_key_types":["ed25519"]},"version":{"app":"5"},"abci":{"vote_extensions_enable_height":"0"}}`
	if string(b) != want {
		t.Fatalf("the protocol's consensus parameters changed:\n%s", b)
	}
}

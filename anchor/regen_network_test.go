package anchor

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	cmtcfg "github.com/cometbft/cometbft/config"
	"github.com/cometbft/cometbft/privval"
	"github.com/cometbft/cometbft/types"

	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/regen"
	"github.com/crn4/writ/regenfile"
	"github.com/crn4/writ/snapshot"
)

func (c *cluster) waitHalted(i int) int64 {
	c.t.Helper()
	last, since := c.height(i), time.Now()
	for time.Since(since) < 5*time.Second {
		time.Sleep(500 * time.Millisecond)
		if h := c.height(i); h != last {
			last, since = h, time.Now()
		}
	}
	return last
}

func TestExportAtSnapshot(t *testing.T) {
	c := newCluster(t, 4, 0, 1)
	c.waitHeight(0, 3)
	tmp := filepath.Join(c.tn.Home(0), "writ", "9"+snapshotExt+".1.tmp")
	if err := os.WriteFile(tmp, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ExportState(c.tn.Home(0)); err == nil {
		t.Fatal("an export opened the block store of a running anchor")
	}
	if _, err := os.Stat(tmp); err != nil {
		t.Fatalf("an export touched the snapshots of a running anchor: %v", err)
	}
	for i := range 4 {
		c.kill(i)
	}
	e, err := ExportState(c.tn.Home(0))
	if err != nil {
		t.Fatalf("export at the height of the newest snapshot: %v", err)
	}
	if e.File.Height < 3 || e.File.Time == 0 {
		t.Fatalf("export at %d, time %d", e.File.Height, e.File.Time)
	}
}

func TestRegenesisHomes(t *testing.T) {
	w := newNet(t, 4)
	w.blocks(2)
	w.toRules(fold.Rules)
	var tk snapshot.Taker
	e := &regenfile.Export{HeaderHash: [32]byte{3}, File: tk.File(w.app.s, uint64(w.app.height), w.app.time, 2, 1<<20)}
	tn := Testnet{Dir: t.TempDir(), Anchors: 2, Host: "127.0.0.1", BasePort: 40000}
	keys, err := tn.Keys()
	if err != nil {
		t.Fatal(err)
	}
	record := func(keys []genesis.Anchor) *regen.Record {
		var anchors []op.Anchor
		for _, a := range keys {
			var v op.ValidatorKey
			raw, _ := hex.DecodeString(a.Validator)
			copy(v[:], raw)
			pk, err := a.Freshness.PubKey()
			if err != nil {
				t.Fatal(err)
			}
			anchors = append(anchors, op.Anchor{Validator: v, Freshness: pk})
		}
		as, err := op.NewAnchors(anchors...)
		if err != nil {
			t.Fatal(err)
		}
		r := &regen.Record{Number: 1, ChainID: []byte(chainID + "-2"), AppVersion: w.app.s.Version(w.app.time), Anchors: as, Height: e.File.Height,
			HeaderHash: e.HeaderHash, AppHash: e.File.AppHash, GenesisTime: e.File.Time}
		if err := r.Sign(&w.root, 0, rand.Reader); err != nil {
			t.Fatal(err)
		}
		return r
	}
	other := Testnet{Dir: t.TempDir(), Anchors: 1, Host: "127.0.0.1", BasePort: 40000}
	stranger, err := other.Keys()
	if err != nil {
		t.Fatal(err)
	}
	if err := tn.Regenesis(record([]genesis.Anchor{keys[0], stranger[0]}), e); !errors.Is(err, ErrRegenesisHome) {
		t.Fatalf("a home whose keys are not in the record: %v", err)
	}
	if err := tn.Regenesis(record(keys[:1]), e); !errors.Is(err, ErrRegenesisHome) {
		t.Fatalf("more homes than anchors: %v", err)
	}
	cfg := cmtcfg.DefaultConfig()
	cfg.SetRoot(tn.Home(1))
	pv := privval.LoadFilePV(cfg.PrivValidatorKeyFile(), cfg.PrivValidatorStateFile())
	pv.LastSignState.Height = 9
	pv.Save()
	if err := tn.Regenesis(record(keys), e); !errors.Is(err, ErrRegenesisHome) {
		t.Fatalf("a home that signed on a chain: %v", err)
	}
	pv.LastSignState.Height = 0
	pv.Save()
	r := record(keys)
	if err := tn.Regenesis(r, e); err != nil {
		t.Fatal(err)
	}
	doc, err := types.GenesisDocFromFile(cfg.GenesisFile())
	if err != nil || doc.InitialHeight != int64(e.File.Height)+1 || doc.ChainID != chainID+"-2" || r.AppVersion != fold.Rules ||
		doc.ConsensusParams.Version.App != r.AppVersion {
		t.Fatalf("genesis: app version %d of a record of %d: %v", doc.ConsensusParams.Version.App, r.AppVersion, err)
	}
	if err := ownCometParams(doc.ConsensusParams); err != nil {
		t.Fatalf("the genesis after Regenesis: %v", err)
	}
	empty := &App{}
	if !isAnchor(empty, pv, cfg) {
		t.Fatal("an anchor of the record is not an anchor of the new chain")
	}
	ocfg := cmtcfg.DefaultConfig()
	ocfg.SetRoot(other.Home(0))
	if isAnchor(empty, privval.LoadFilePV(ocfg.PrivValidatorKeyFile(), ocfg.PrivValidatorStateFile()), cfg) {
		t.Fatal("a key outside the record is an anchor of the new chain")
	}
}

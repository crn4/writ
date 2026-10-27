package anchor

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	cmtcfg "github.com/cometbft/cometbft/config"
	"github.com/cometbft/cometbft/privval"
	"github.com/cometbft/cometbft/types"

	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/regen"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/snapshot"
)

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	b, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(to), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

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

func TestRegenesis(t *testing.T) {
	o := newOperator(t, "root-key", "m1", "m2")
	fields := strings.Fields(o.run("key show root-key"))
	raw, err := hex.DecodeString(fields[2])
	if err != nil {
		t.Fatal(err)
	}
	rootKey, err := op.NewPubKey(sig.Ed25519, raw)
	if err != nil {
		t.Fatal(err)
	}
	c := newClusterOf(t, 4, 0, 0, rootKey, nil)
	c.waitHeight(0, 2)
	cfg := cmtcfg.DefaultConfig()
	cfg.SetRoot(c.tn.Home(0))
	o.run("chain init -genesis " + cfg.GenesisFile() + " -rpc " + c.tn.RPC(0))
	o.op("grant -as root -subject m1 -label m1 -caps grant:t1 -limit 1 -term 6d", "root-key", "m1")
	o.submit("root:1")
	c.kill(2)
	c.kill(3)
	c.waitHalted(0)
	o.run("chain sync")
	c.kill(0)
	c.kill(1)
	dir := t.TempDir()
	var exports []*regen.Export
	for i := range 2 {
		e, err := ExportState(c.tn.Home(i))
		if err != nil {
			t.Fatal(err)
		}
		exports = append(exports, e)
	}
	e := exports[0]
	if e.File.AppHash != exports[1].File.AppHash || e.HeaderHash != exports[1].HeaderHash {
		t.Fatal("survivors disagree")
	}
	exportFile := filepath.Join(dir, "export")
	if err := os.WriteFile(exportFile, e.Append(nil), 0o600); err != nil {
		t.Fatal(err)
	}

	tn := Testnet{Dir: t.TempDir(), Anchors: 4, Host: "127.0.0.1", BasePort: freeBase(t, 4), CommitMS: 300, EmptyBlocks: 1}
	for i := range 2 {
		for _, f := range []string{"config/priv_validator_key.json", FreshnessFile} {
			copyFile(t, filepath.Join(c.tn.Home(i), f), filepath.Join(tn.Home(i), f))
		}
	}
	keys, _, err := tn.Keys()
	if err != nil {
		t.Fatal(err)
	}
	var specs []string
	for _, a := range keys {
		pk, err := a.Freshness.PubKey()
		if err != nil {
			t.Fatal(err)
		}
		specs = append(specs, fmt.Sprintf("%s:%x", a.Validator, pk.Bytes))
	}
	record := filepath.Join(dir, "record")
	start := uint64(time.Now().Unix()) + 3
	o.run(fmt.Sprintf("regen draft -export %s -chain %s-2 -anchors %s -time %d -out %s", exportFile, chainID, strings.Join(specs, ","), start, record))
	o.run("regen sign " + record + " -key root-key")
	rb, err := os.ReadFile(record)
	if err != nil {
		t.Fatal(err)
	}
	lim := params.Default().Limits
	r, err := regen.Decode(rb, &lim)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		if err := SameExport(c.tn.Home(i), r); err != nil {
			t.Fatal(err)
		}
	}
	forged := *r
	forged.HeaderHash[0] ^= 1
	if err := SameExport(c.tn.Home(0), &forged); !errors.Is(err, ErrRegenesisHome) {
		t.Fatalf("a survivor accepted another header at H: %v", err)
	}
	cfg1 := cmtcfg.DefaultConfig()
	cfg1.SetRoot(tn.Home(1))
	stateFile := cfg1.PrivValidatorStateFile()
	fresh, err := os.ReadFile(stateFile)
	if err != nil {
		t.Fatal(err)
	}
	copyFile(t, filepath.Join(c.tn.Home(1), "data/priv_validator_state.json"), stateFile)
	if err := tn.Regenesis(r, e); !errors.Is(err, ErrRegenesisHome) {
		t.Fatalf("a home with the signing state of the old chain: %v", err)
	}
	if err := os.WriteFile(stateFile, fresh, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := tn.Regenesis(r, e); err != nil {
		t.Fatal(err)
	}
	c.start(0)
	c.start(1)
	c.waitHeight(0, int64(r.Height))
	if out := o.run("chain regenesis -record " + record + " -rpc " + tn.RPC(1)); !strings.Contains(out, "switched to chain") {
		t.Fatalf("switch:\n%s", out)
	}
	c.kill(0)
	c.kill(1)
	next := &cluster{t: t, tn: tn, bin: c.bin, g: c.g, w: c.w, procs: make([]*exec.Cmd, 4)}
	t.Cleanup(func() {
		for i := range next.procs {
			next.kill(i)
		}
	})
	for i := range 4 {
		next.start(i)
	}
	top := int64(r.Height) + 3
	for i := range 4 {
		next.waitHeight(i, top)
	}
	next.sameHashes(top, 0, 1, 2, 3)
	o.op("grant -as root -subject m2 -label m2 -caps grant:t1 -limit 1 -term 6d", "root-key", "m2")
	o.submit("root:2")
	if out := o.run("chain show"); !strings.Contains(out, "era root:2 subject m2") || !strings.Contains(out, "era root:1 subject m1") {
		t.Fatalf("show after the switch:\n%s", out)
	}
	applied := int64(0)
	for i := range 4 {
		applied = max(applied, next.height(i))
	}
	next.waitHeight(2, applied)
	joiner := newOperator(t, "j")
	joiner.run("chain init -genesis " + cfg1.GenesisFile() + " -rpc " + tn.RPC(2))
	if out := joiner.run("chain show"); !strings.Contains(out, "era root:2 subject m2") || !strings.Contains(out, "era root:1 subject m1") {
		t.Fatalf("a home joined from the new genesis:\n%s", out)
	}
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
	var tk snapshot.Taker
	e := &regen.Export{HeaderHash: [32]byte{3}, File: tk.File(w.app.s, uint64(w.app.height), w.app.time, 2, 1<<20)}
	tn := Testnet{Dir: t.TempDir(), Anchors: 2, Host: "127.0.0.1", BasePort: 40000}
	keys, _, err := tn.Keys()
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
		r := &regen.Record{Number: 1, ChainID: []byte(chainID + "-2"), Anchors: as, Height: e.File.Height, HeaderHash: e.HeaderHash,
			AppHash: e.File.AppHash, GenesisTime: e.File.Time, AppVersion: 2}
		if err := r.Sign(&w.root, 0, rand.Reader); err != nil {
			t.Fatal(err)
		}
		return r
	}
	other := Testnet{Dir: t.TempDir(), Anchors: 1, Host: "127.0.0.1", BasePort: 40000}
	stranger, _, err := other.Keys()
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
	if err := tn.Regenesis(record(keys), e); err != nil {
		t.Fatal(err)
	}
	doc, err := types.GenesisDocFromFile(cfg.GenesisFile())
	if err != nil || doc.InitialHeight != int64(e.File.Height)+1 || doc.ChainID != chainID+"-2" || doc.ConsensusParams.Version.App != 2 {
		t.Fatalf("genesis: %v", err)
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

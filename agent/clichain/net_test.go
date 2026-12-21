package clichain_test

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	cmtcfg "github.com/cometbft/cometbft/config"

	"github.com/crn4/writ/agent/clichain"
	"github.com/crn4/writ/anchor"
	"github.com/crn4/writ/anchor/anchortest"
	"github.com/crn4/writ/cli"
	"github.com/crn4/writ/cli/config"
	"github.com/crn4/writ/internal/tmpbin"
	"github.com/crn4/writ/keyfile"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/regen"
	"github.com/crn4/writ/regenfile"
	"github.com/crn4/writ/sig"
)

var anchorBin string

func TestMain(m *testing.M) {
	flag.Parse()
	if testing.Short() {
		os.Exit(m.Run())
	}
	dir, err := tmpbin.Dir()
	if err != nil {
		panic(err)
	}
	if anchorBin, err = anchortest.Build(dir); err != nil {
		panic(err)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

const adminCaps = "grant:t1/*,enroll:t1/*,rule:t1/*,route:t1/*,enroll-own:t1/*,route-own"

var queued = regexp.MustCompile(`queued (\S+)`)

type operator struct {
	t   *testing.T
	e   *cli.Env
	out bytes.Buffer
	wg  int
}

func newOperator(t *testing.T, keys ...string) *operator {
	c := config.Default(t.TempDir())
	c.KDF = keyfile.KDF{Time: 1, MemoryKiB: 8 << 10, Threads: 1}
	o := &operator{t: t}
	o.e = &cli.Env{Config: c, Out: &o.out, Rand: rand.Reader, Now: func() uint64 { return uint64(time.Now().Unix()) },
		Passphrase: func(string, bool) ([]byte, error) { return []byte("pw"), nil }, Chain: clichain.New()}
	for _, k := range keys {
		o.run("key new " + k)
	}
	return o
}

func (o *operator) exec(cmd string) (string, error) {
	o.out.Reset()
	err := cli.Run(o.e, strings.Fields(cmd))
	return o.out.String(), err
}

func (o *operator) run(cmd string) string {
	o.t.Helper()
	out, err := o.exec(cmd)
	if err != nil {
		o.t.Fatalf("%s: %v\n%s", cmd, err, out)
	}
	return out
}

func (o *operator) op(cmd string, signers ...string) string {
	o.t.Helper()
	m := queued.FindStringSubmatch(o.run("op " + cmd))
	if m == nil {
		o.t.Fatalf("op %s: nothing queued", cmd)
	}
	for _, k := range signers {
		o.run("sign " + m[1] + " -key " + k)
	}
	return m[1]
}

func (o *operator) submit(want ...string) {
	o.t.Helper()
	out := o.run("chain submit")
	for _, w := range want {
		if !strings.Contains(out, w+" applied") {
			o.t.Fatalf("submit: want %s applied:\n%s", w, out)
		}
	}
}

func (o *operator) wgKey() string {
	o.wg++
	return fmt.Sprintf("%064x", o.wg)
}

func (o *operator) rootKey() op.PubKey {
	o.t.Helper()
	raw, err := hex.DecodeString(strings.Fields(o.run("key show root-key"))[2])
	if err != nil {
		o.t.Fatal(err)
	}
	p, err := op.NewPubKey(sig.Ed25519, raw)
	if err != nil {
		o.t.Fatal(err)
	}
	return p
}

func (o *operator) chainConfig() map[string]any {
	o.t.Helper()
	b, err := os.ReadFile(filepath.Join(o.e.Config.Chain(), "chain.json"))
	if err != nil {
		o.t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		o.t.Fatal(err)
	}
	return m
}

func urls(tn *anchor.Testnet, order ...int) string {
	var out []string
	for _, i := range order {
		out = append(out, tn.URL(i))
	}
	return strings.Join(out, ",")
}

func genesisFile(home string) string {
	cfg := cmtcfg.DefaultConfig()
	cfg.SetRoot(home)
	return cfg.GenesisFile()
}

func sameHashes(t *testing.T, c *anchortest.Cluster, at int64, live ...int) {
	t.Helper()
	want := c.AppHash(live[0], at)
	for _, i := range live[1:] {
		if got := c.AppHash(i, at); !bytes.Equal(got, want) {
			t.Fatalf("anchor %d AppHash at %d: %x, anchor %d: %x", i, at, got, live[0], want)
		}
	}
}

func TestOperatorScenarioOnChain(t *testing.T) {
	if testing.Short() {
		t.Skip("runs CometBFT nodes")
	}
	o := newOperator(t, "root-key", "a", "b", "n1", "c", "d", "honest", "thief", "ci1", "e", "u", "phone")
	c := anchortest.NewRooted(t, anchorBin, 4, o.rootKey())
	c.WaitHeight(0, 2)
	o.run("chain init -genesis " + genesisFile(c.TN.Home(0)) + " -rpc " + urls(&c.TN, 1, 2, 3))
	if out := o.run("chain sync"); !strings.Contains(out, "trusting block 1 (") || !strings.Contains(out, "verified head ") {
		t.Fatalf("the first sync:\n%s", out)
	}
	if cfg := o.chainConfig(); cfg["trust_height"] != 1.0 || cfg["trust_hash"] != hex.EncodeToString(c.BlockHash(0, 1)) {
		t.Fatalf("the trust root: %v", cfg)
	}
	o.op("grant -as root -subject a -label a -caps "+adminCaps+" -limit 2 -term 6d", "root-key", "a")
	o.op("grant -as root -subject b -label b -caps "+adminCaps+" -limit 2 -term 6d", "root-key", "b")
	o.submit("root:1", "root:2")
	o.op(fmt.Sprintf("enroll -as a -era root:1 -node n1 -wg %s -name n1 -area t1 -tags t1", o.wgKey()), "a", "n1")
	o.submit("a:1")
	o.op("revoke-era -as a -target root:1", "a")
	if out := o.run("op adopt -as b -era root:2 -facts a:1.0,a:1.1"); !strings.Contains(out, "node key") {
		t.Fatalf("adopt display:\n%s", out)
	}
	o.run("sign b:1 -key b")
	o.submit("b:1")
	out := o.run("chain show")
	if !strings.Contains(out, "node a:1.0 n1 in force") {
		t.Fatalf("the adopted node must stay in force:\n%s", out)
	}
	o.op("grant -as root -subject d -label d -caps "+adminCaps+" -limit 2 -term 6d", "root-key", "d")
	o.op("grant -as root -subject c -label c -caps "+adminCaps+" -limit 2 -term 6d", "root-key", "c")
	o.submit("root:3", "root:4")
	o.op(fmt.Sprintf("enroll -as c -era root:4 -node honest -wg %s -name honest -area t1 -tags t1", o.wgKey()), "c", "honest")
	o.op(fmt.Sprintf("enroll -as c -era root:4 -node thief -wg %s -name thief -area t1 -tags t1", o.wgKey()), "c", "thief")
	o.op("allow -as c -era root:4 -from t1 -to t1 -ports tcp:22", "c")
	o.submit("c:1", "c:2", "c:3")
	o.op("revoke-subject -as root -subject c", "root-key")
	o.run("chain submit")
	if q := o.run("queue"); strings.Contains(q, "revoke") {
		t.Fatalf("applied Revokes stay queued:\n%s", q)
	}
	o.op("adopt -as d -era root:3 -facts c:1.0,c:1.1", "d")
	o.submit("d:1")
	out = o.run("chain show")
	if !strings.Contains(out, "node c:1.0 honest in force") || strings.Contains(out, "node c:2.0 thief in force") ||
		strings.Contains(out, "allow c:3.0 in force") {
		t.Fatalf("theft scenario:\n%s", out)
	}
	o.op(fmt.Sprintf("enroll -as b -era root:2 -node ci1 -wg %s -name ci1 -area t1 -tags t1", o.wgKey()), "b", "ci1")
	o.submit("b:2")
	if out := o.run("chain show"); !strings.Contains(out, "node b:2.0 ci1 in force") {
		t.Fatalf("CI node:\n%s", out)
	}
	o.op("grant -as root -subject e -label e -caps "+adminCaps+" -limit 2 -term 25s", "root-key", "e")
	o.submit("root:5")
	o.op("grant -as e -era root:5 -subject u -label u -caps enroll-own:t1/*,rule:t1/* -limit 1 -term 25s", "e", "u")
	o.submit("e:1")
	o.op(fmt.Sprintf("enroll -as u -era e:1 -node phone -wg %s -name phone -personal -tags t1", o.wgKey()), "u", "phone")
	o.submit("u:1")
	deadline := time.Now().Add(60 * time.Second)
	for strings.Contains(o.run("chain show"), "node u:1.0 phone in force") {
		if time.Now().After(deadline) {
			t.Fatal("the phone must be out of force after the terms")
		}
		time.Sleep(time.Second)
	}
	o.op("grant -as root -subject e -caps "+adminCaps+" -limit 2 -term 9d", "root-key", "e")
	o.submit("root:6")
	o.op("grant -as e -era root:6 -subject u -caps enroll-own:t1/*,rule:t1/* -limit 1 -term 8d", "e", "u")
	o.submit("e:2")
	o.op("adopt -as u -era e:2 -facts u:1.0,u:1.1", "u")
	o.submit("u:2")
	if out := o.run("chain show"); !strings.Contains(out, "node u:1.0 phone in force") {
		t.Fatalf("the adopted phone must be in force:\n%s", out)
	}
	top := c.Height(1)
	c.WaitHeight(0, top+1)
	o.run("chain sync")
	sameHashes(t, c, top, 0, 1, 2, 3)
	if _, err := o.exec("chain trust " + fmt.Sprintf("%d:%x", top, c.BlockHash(0, top))); err == nil {
		t.Fatal("a trusted block below the home's height was taken")
	}
	var home int64
	synced := o.run("chain sync")
	if _, err := fmt.Sscanf(synced[strings.LastIndex(synced, "verified head "):], "verified head %d:", &home); err != nil {
		t.Fatal(err)
	}
	next := max(home, c.Height(0)) + 2
	c.WaitHeight(0, next)
	o.run("chain trust " + fmt.Sprintf("%d:%x", next, c.BlockHash(0, next)))
	if out := o.run("chain sync"); strings.Contains(out, "not reachable") || !strings.Contains(out, "verified head ") {
		t.Fatalf("a sync from a new trusted block:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(o.e.Config.Chain(), "head")); err != nil {
		t.Fatalf("no saved head: %v", err)
	}
	c.WaitHeight(0, c.Height(0)+2)
	o.run(fmt.Sprintf("chain trust %d:%064x", c.Height(0), 1))
	if out, err := o.exec("chain sync"); err == nil && !strings.Contains(out, "not reachable") {
		t.Fatalf("a trusted block that is not on the chain:\n%s", out)
	}
}

func waitHalted(c *anchortest.Cluster, i int) int64 {
	last, since := c.Height(i), time.Now()
	for time.Since(since) < 5*time.Second {
		time.Sleep(500 * time.Millisecond)
		if h := c.Height(i); h != last {
			last, since = h, time.Now()
		}
	}
	return last
}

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

func TestRegenesis(t *testing.T) {
	if testing.Short() {
		t.Skip("runs CometBFT nodes")
	}
	o := newOperator(t, "root-key", "m1", "m2")
	c := anchortest.NewRooted(t, anchorBin, 4, o.rootKey())
	c.WaitHeight(0, 2)
	o.run("chain init -genesis " + genesisFile(c.TN.Home(0)) + " -rpc " + urls(&c.TN, 0, 1, 2, 3))
	o.op("grant -as root -subject m1 -label m1 -caps grant:t1 -limit 1 -term 6d", "root-key", "m1")
	o.submit("root:1")
	c.Kill(2)
	c.Kill(3)
	waitHalted(c, 0)
	o.run("chain sync")
	c.Kill(0)
	c.Kill(1)
	dir := t.TempDir()
	var exports []*regenfile.Export
	for i := range 2 {
		e, err := anchor.ExportState(c.TN.Home(i))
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

	tn := anchor.Testnet{Dir: t.TempDir(), Anchors: 4, Host: "127.0.0.1", BasePort: anchortest.FreeBase(t, 4), CommitMS: 300, Renewal: 10, SourceConns: 64}
	for i := range 2 {
		for _, f := range []string{"config/priv_validator_key.json", anchor.FreshnessFile} {
			copyFile(t, filepath.Join(c.TN.Home(i), f), filepath.Join(tn.Home(i), f))
		}
	}
	keys, err := tn.Keys()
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
	o.run(fmt.Sprintf("regen draft -export %s -chain %s-2 -anchors %s -time %d -out %s", exportFile, anchortest.ChainID, strings.Join(specs, ","), start, record))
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
		if err := anchor.SameExport(c.TN.Home(i), r); err != nil {
			t.Fatal(err)
		}
	}
	forged := *r
	forged.HeaderHash[0] ^= 1
	if err := anchor.SameExport(c.TN.Home(0), &forged); !errors.Is(err, anchor.ErrRegenesisHome) {
		t.Fatalf("a survivor accepted another header at H: %v", err)
	}
	cfg1 := cmtcfg.DefaultConfig()
	cfg1.SetRoot(tn.Home(1))
	stateFile := cfg1.PrivValidatorStateFile()
	fresh, err := os.ReadFile(stateFile)
	if err != nil {
		t.Fatal(err)
	}
	copyFile(t, filepath.Join(c.TN.Home(1), "data/priv_validator_state.json"), stateFile)
	if err := tn.Regenesis(r, e); !errors.Is(err, anchor.ErrRegenesisHome) {
		t.Fatalf("a home with the signing state of the old chain: %v", err)
	}
	if err := os.WriteFile(stateFile, fresh, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := tn.Regenesis(r, e); err != nil {
		t.Fatal(err)
	}
	c.Start(0)
	c.Start(1)
	c.WaitHeight(0, int64(r.Height))
	if out := o.run("chain regenesis -record " + record + " -rpc " + urls(&tn, 1, 0, 2, 3)); !strings.Contains(out, "switched to chain") {
		t.Fatalf("switch:\n%s", out)
	}
	c.Kill(0)
	c.Kill(1)
	next := anchortest.Attach(t, anchorBin, tn, c.G)
	for i := range 4 {
		next.Start(i)
	}
	top := int64(r.Height) + 3
	for i := range 4 {
		next.WaitHeight(i, top)
	}
	sameHashes(t, next, top, 0, 1, 2, 3)
	o.op("grant -as root -subject m2 -label m2 -caps grant:t1 -limit 1 -term 6d", "root-key", "m2")
	o.submit("root:2")
	if cfg := o.chainConfig(); cfg["trust_height"] != float64(r.Height+1) || cfg["trust_hash"] != hex.EncodeToString(next.BlockHash(0, int64(r.Height)+1)) {
		t.Fatalf("the new chain's trust root: %v", cfg)
	}
	if out := o.run("chain show"); !strings.Contains(out, "era root:2 subject m2") || !strings.Contains(out, "era root:1 subject m1") {
		t.Fatalf("show after the switch:\n%s", out)
	}
	applied := int64(0)
	for i := range 4 {
		applied = max(applied, next.Height(i))
	}
	next.WaitHeight(2, applied)
	joiner := newOperator(t, "j")
	joiner.run("chain init -genesis " + cfg1.GenesisFile() + " -rpc " + urls(&tn, 2, 3, 0, 1))
	if out := joiner.run("chain show"); !strings.Contains(out, "era root:2 subject m2") || !strings.Contains(out, "era root:1 subject m1") {
		t.Fatalf("a home joined from the new genesis:\n%s", out)
	}
}

func TestChainInitFromASnapshotOfTheAnchors(t *testing.T) {
	if testing.Short() {
		t.Skip("runs CometBFT nodes")
	}
	c := anchortest.NewTuned(t, anchorBin, 1, func(tn *anchor.Testnet) { tn.Snapshots, tn.Keep, tn.Renewal = 1, 64, 1 })
	c.WaitHeight(0, 3)
	for i := range 3 {
		k := anchortest.Key(t, fmt.Sprintf("admin %d", i))
		c.Submit(0, c.Grant(&k, uint64(i+1)))
	}
	c.WaitHeight(0, c.Height(0)+4)
	top := c.Height(0) - 1
	for _, s := range []struct {
		name  string
		trust string
		says  string
	}{
		{"from a snapshot", fmt.Sprintf(" -trust %d:%x", top, c.BlockHash(0, top)), "from the snapshot at block"},
		{"from the genesis", "", "chain "},
	} {
		o := newOperator(t)
		out := o.run("chain init -genesis " + genesisFile(c.TN.Home(0)) + " -rpc " + urls(&c.TN, 0) + s.trust)
		if !strings.Contains(out, s.says) || s.trust != "" && strings.Contains(out, "replaying from the genesis") {
			t.Fatalf("%s: chain init:\n%s", s.name, out)
		}
		start := time.Now()
		if out := o.run("chain sync"); !strings.Contains(out, "verified head") {
			t.Fatalf("%s: chain sync:\n%s", s.name, out)
		}
		t.Logf("%s: chain sync %v", s.name, time.Since(start))
	}
	o := newOperator(t)
	forged := c.BlockHash(0, top)
	forged[0] ^= 1
	if out, err := o.exec(fmt.Sprintf("chain init -genesis %s -rpc %s -trust %d:%x", genesisFile(c.TN.Home(0)), urls(&c.TN, 0), top, forged)); !errors.Is(err, cli.ErrBootRefused) {
		t.Fatalf("another hash at the trusted block: %v\n%s", err, out)
	}
	gone := httptest.NewTLSServer(http.NotFoundHandler())
	down := gone.URL
	gone.Close()
	for _, rpc := range []string{urls(&c.TN, 0) + "," + down, down + "," + urls(&c.TN, 0)} {
		o := newOperator(t)
		out, err := o.exec(fmt.Sprintf("chain init -genesis %s -rpc %s -trust %d:%x", genesisFile(c.TN.Home(0)), rpc, top, forged))
		if !errors.Is(err, cli.ErrBootFailed) || !strings.Contains(err.Error(), "check -trust") || strings.Contains(out, "replaying from the genesis") {
			t.Fatalf("another hash at the trusted block from one anchor, the other down (%s): %v\n%s", rpc, err, out)
		}
		for _, left := range []string{o.e.Config.Chain(), o.e.Config.Chain() + ".tried", o.e.Config.Chain() + ".new"} {
			if _, err := os.Lstat(left); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("a failed init left %s: %v", left, err)
			}
		}
	}
}

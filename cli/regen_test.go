package cli

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/optext"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/regen"
	"github.com/crn4/writ/regenfile"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/snapshot"
)

func TestRegenDraftAndSign(t *testing.T) {
	s := newShell(t, "a", "f")
	s.grant("root", "", "a", adminCaps, 2, "6d")
	s.block("dev block")
	l := s.ledger()
	var tk snapshot.Taker
	x := regenfile.Export{HeaderHash: [32]byte{1}, File: tk.File(l.State(), l.Height(), l.Time(), 10, 15<<20)}
	dir := t.TempDir()
	exportFile, record := filepath.Join(dir, "export"), filepath.Join(dir, "record")
	if err := os.WriteFile(exportFile, x.Append(nil), 0o600); err != nil {
		t.Fatal(err)
	}
	fresh := strings.Fields(s.run("key show f"))[2]
	spec := fmt.Sprintf("%064x:%s", 5, fresh)
	draft := fmt.Sprintf("regen draft -export %s -chain writ-2 -anchors %s -time %d -out %s", exportFile, spec, genesisTime+5, record)
	if out := s.run(draft); !strings.Contains(out, "Regenesis 1: chain writ-2 from height 1") {
		t.Fatalf("draft:\n%s", out)
	}
	if _, err := s.exec(draft); err == nil {
		t.Fatal("a draft overwrote an existing record")
	}
	if _, err := s.exec("regen sign " + record + " -key a"); err == nil || !strings.Contains(err.Error(), "not a root key") {
		t.Fatalf("a non-root key signed: %v", err)
	}
	s.run("regen sign " + record + " -key root-key")
	lim := params.Default().Limits
	r, err := readRecord(record, &lim)
	if err != nil || len(r.RootSigs) != 1 {
		t.Fatalf("record: %v", err)
	}
	st, err := x.File.State()
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Verify(st, x.File.Time); err != nil {
		t.Fatalf("the signed record: %v", err)
	}
	for _, bad := range []string{
		fmt.Sprintf("regen draft -export %s -chain writ-2 -anchors 05:%s -out %s", exportFile, fresh, record+"2"),
		fmt.Sprintf("regen draft -export %s -chain %s -anchors %s -out %s", exportFile, "writ-dev", spec, record+"3"),
		fmt.Sprintf("regen draft -export %s -chain writ-2 -anchors %s -time %d -out %s", exportFile, spec, genesisTime-5, record+"4"),
	} {
		if _, err := s.exec(bad); err == nil {
			t.Fatalf("%s: accepted", bad)
		}
	}
}

const twoNew = "https://127.0.0.1:2,https://127.0.0.1:3"

func TestChainRegenesisSwitch(t *testing.T) {
	s := newShell(t, "f")
	s.asChain(t, chainJSON(nowhere, nowhere+"2"))
	l := s.ledger()
	fresh := strings.Fields(s.run("key show f"))[2]
	k, err := hex.DecodeString(fresh)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := op.NewPubKey(sig.Ed25519, k)
	if err != nil {
		t.Fatal(err)
	}
	as, err := op.NewAnchors(op.Anchor{Validator: op.ValidatorKey{5}, Freshness: pk})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name string, height uint64) string {
		r := &regen.Record{Number: 1, ChainID: []byte("writ-2"), Anchors: as, Height: height, AppHash: l.State().AppHash(), GenesisTime: genesisTime + 5}
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, r.Append(nil), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	ahead, unsigned := write("ahead", 2), write("unsigned", 0)
	if _, err := s.exec("chain regenesis -record " + ahead + " -rpc " + twoNew); err == nil || !strings.Contains(err.Error(), "up to 1 first") {
		t.Fatalf("a record two blocks ahead: %v", err)
	}
	if _, err := s.exec("chain regenesis -record " + unsigned + " -rpc " + twoNew); !errors.Is(err, regen.ErrSignature) {
		t.Fatalf("an unsigned record: %v", err)
	}
	s.run("regen sign " + unsigned + " -key root-key")
	if err := os.Mkdir(s.e.Config.Chain()+".0", 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := s.exec("chain regenesis -record " + unsigned + " -rpc " + twoNew); err == nil || !strings.HasPrefix(err.Error(), "chain regenesis: ") {
		t.Fatalf("a taken old chain directory: %v", err)
	}
	if _, err := os.Stat(s.e.Config.Chain() + ".new"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a refused switch left the new chain directory: %v", err)
	}
	if err := os.Remove(s.e.Config.Chain() + ".0"); err != nil {
		t.Fatal(err)
	}
	if out := s.run("chain regenesis -record " + unsigned + " -rpc " + twoNew); !strings.Contains(out, "switched to chain writ-2") {
		t.Fatalf("switch:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(s.e.Config.Chain(), "base")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(s.e.Config.Chain() + ".new"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the new chain directory is left: %v", err)
	}
	if _, err := s.exec("chain regenesis -record " + unsigned + " -rpc " + twoNew); err == nil {
		t.Fatal("the same record switched twice")
	}
	out := filepath.Join(dir, "bundle.json")
	if _, err := s.exec("chain bundle -server root:1.0 -endpoint 192.0.2.1:51820 -out " + out); err == nil || !strings.Contains(err.Error(), "Regenesis") {
		t.Fatalf("a bundle after Regenesis: %v", err)
	}
	if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a refused bundle wrote its file: %v", err)
	}
}

func TestChainInitFromRegenesis(t *testing.T) {
	s := newShell(t, "f")
	l := s.ledger()
	fresh := strings.Fields(s.run("key show f"))[2]
	k, err := hex.DecodeString(fresh)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := op.NewPubKey(sig.Ed25519, k)
	if err != nil {
		t.Fatal(err)
	}
	as, err := op.NewAnchors(op.Anchor{Validator: op.ValidatorKey{5}, Freshness: pk})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "record")
	r := &regen.Record{Number: 1, ChainID: []byte("writ-2"), Anchors: as, Height: 5, AppHash: l.State().AppHash(), GenesisTime: genesisTime + 5}
	if err := os.WriteFile(path, r.Append(nil), 0o600); err != nil {
		t.Fatal(err)
	}
	s.run("regen sign " + path + " -key root-key")
	lim := params.Default().Limits
	signed, err := readRecord(path, &lim)
	if err != nil {
		t.Fatal(err)
	}
	var tk snapshot.Taker
	f := tk.File(l.State(), 5, genesisTime, 10, 15<<20)
	appState, err := json.Marshal(regenfile.Genesis{Record: signed.Append(nil), State: f.Append(nil)})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(s.e.Config.Dev()); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		chain string
		ok    bool
	}{{"writ-dev", false}, {"writ-2", true}} {
		doc, err := json.Marshal(map[string]any{"chain_id": c.chain, "app_state": json.RawMessage(appState)})
		if err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(dir, c.chain+".json")
		if err := os.WriteFile(file, doc, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := s.exec("chain init -genesis " + file + " -rpc " + twoNew + " -trust 5:" + strings.Repeat("ab", 32)); c.ok && !errors.Is(err, ErrValue) {
			t.Fatalf("chain %s: a trusted block at H: %v", c.chain, err)
		}
		if _, err := os.Stat(s.e.Config.Chain()); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("chain %s: a refused init left the chain directory: %v", c.chain, err)
		}
		out, err := s.exec("chain init -genesis " + file + " -rpc " + twoNew)
		if (err == nil) != c.ok {
			t.Fatalf("chain %s: %v\n%s", c.chain, err, out)
		}
		if _, err := os.Stat(s.e.Config.Chain()); (err == nil) != c.ok {
			t.Fatalf("chain %s: the chain directory: %v", c.chain, err)
		}
	}
	if _, err := os.Stat(filepath.Join(s.e.Config.Chain(), "base")); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(s.e.Config.Chain()); err != nil {
		t.Fatal(err)
	}
	if out, err := s.exec("chain init -genesis " + filepath.Join(dir, "writ-2.json") + " -rpc " + twoNew + " -trust 6:" + strings.Repeat("ab", 32)); err != nil {
		t.Fatalf("a trusted block above H: %v\n%s", err, out)
	}
	if c, err := s.e.chainConfig(); err != nil || c.TrustHeight != 6 {
		t.Fatalf("the trusted block above H: %+v %v", c, err)
	}
}

func TestAnchorSpecsWithAddresses(t *testing.T) {
	k := strings.Fields(newShell(t, "f").run("key show f"))[2]
	v := fmt.Sprintf("%064x", 5)
	const node = "ab000000000000000000000000000000000000cd"
	as, err := anchorList(v + ":" + k + "@203.0.113.7:26662/26656/" + node)
	want := op.Endpoint{Addr: op.Address{Addr: [16]byte{203, 0, 113, 7}, Size: 4}, Port: 26662, P2PPort: 26656, NodeID: [20]byte{0xab, 19: 0xcd}}
	if err != nil || len(as) != 1 || !as[0].HasEndpoint || as[0].Endpoint != want || optext.Endpoint(as[0]) != " at 203.0.113.7:26662 p2p 26656 node "+node {
		t.Fatalf("an addressed anchor: %v %+v", err, as)
	}
	if as, err := anchorList(v + ":" + k); err != nil || as[0].HasEndpoint || optext.Endpoint(as[0]) != "" {
		t.Fatalf("an anchor without an address: %v %+v", err, as)
	}
	if as, err := anchorList(v + ":" + k + "@[2001:db8::7]:443/1/" + node); err != nil || optext.Endpoint(as[0]) != " at [2001:db8::7]:443 p2p 1 node "+node {
		t.Fatalf("an IPv6 address: %v %+v", err, as)
	}
	for _, bad := range []string{"@203.0.113.7:0/26656/" + node, "@203.0.113.7/26656/" + node, "@anchor.example:443/26656/" + node,
		"@[::ffff:203.0.113.7]:443/26656/" + node, "@[2001:db8::7%eth0]:443/26656/" + node, "@2001:db8::7:443/26656/" + node,
		"@203.0.113.7:26662", "@203.0.113.7:26662/26656", "@203.0.113.7:26662/" + node, "@203.0.113.7:26662/0/" + node,
		"@203.0.113.7:26662/65536/" + node, "@203.0.113.7:26662/26662/" + node, "@203.0.113.7:26662/-1/" + node,
		"@203.0.113.7:26662/26656/" + node[:38], "@203.0.113.7:26662/26656/" + node + "00", "@203.0.113.7:26662/26656/" + node[:39] + "g",
		"@203.0.113.7:26662/26656/" + node + "/1", "@203.0.113.7:26662/26656/" + strings.Repeat("0", 40)} {
		if _, err := anchorList(v + ":" + k + bad); err == nil {
			t.Errorf("%s: accepted", bad)
		}
	}
}

func TestRegenShowPrintsAnchorAddresses(t *testing.T) {
	s := newShell(t, "f", "g")
	k1, k2 := strings.Fields(s.run("key show f"))[2], strings.Fields(s.run("key show g"))[2]
	as, err := parseAnchors(fmt.Sprintf("%064x:%s@203.0.113.7:26662/26656/%040x,%064x:%s@[2001:db8::7]:443/26656/%040x", 5, k1, 1, 6, k2, 2))
	if err != nil {
		t.Fatal(err)
	}
	r := &regen.Record{Number: 1, ChainID: []byte("writ-2"), AppVersion: 1, Anchors: as, Height: 3, GenesisTime: genesisTime}
	path := filepath.Join(t.TempDir(), "record")
	if err := os.WriteFile(path, r.Append(nil), 0o600); err != nil {
		t.Fatal(err)
	}
	out := s.run("regen show " + path)
	var specs []string
	for _, line := range strings.Split(out, "\n") {
		if spec, ok := strings.CutPrefix(line, "  anchor "); ok {
			specs = append(specs, spec)
		}
	}
	again, err := parseAnchors(strings.Join(specs, ","))
	if err != nil || !bytes.Equal(again.Append(nil), as.Append(nil)) ||
		!strings.Contains(out, fmt.Sprintf("@203.0.113.7:26662/26656/%040x\n", 1)) || !strings.Contains(out, fmt.Sprintf("@[2001:db8::7]:443/26656/%040x\n", 2)) {
		t.Fatalf("regen show: %v\n%s", err, out)
	}
}

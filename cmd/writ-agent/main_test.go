package main

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/control"
	"github.com/crn4/writ/draft"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
)

type fake struct {
	got  []byte
	key  *sig.PrivateKey
	lies bool
}

func (f *fake) Status() control.Status {
	return control.Status{Node: "abcd", Height: 9, Fresh: true, Relayed: 2, Symmetric: true}
}

func (f *fake) Sign(b []byte) ([]byte, error) {
	f.got = b
	lim := params.Default().Limits
	d, err := draft.Decode(b, &lim)
	if err != nil {
		return nil, err
	}
	if f.lies {
		d.Op.Counter++
		if d, err = draft.New(&d.Op, op.KeyID{}, &lim); err != nil {
			return nil, err
		}
	}
	if _, err := d.Sign(f.key, rand.Reader); err != nil {
		return nil, err
	}
	return d.Append(nil), nil
}

func setup(t *testing.T) (string, *fake) {
	t.Helper()
	sock, err := os.MkdirTemp("", "wm")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(sock) })
	cfg := config.Default()
	root, err := sig.GenerateKey(sig.Ed25519, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rp := root.Public()
	g := genesis.Genesis{ChainID: "c", Time: 1, Params: params.Default(), Threshold: 1,
		RootKeys: []genesis.Key{genesis.KeyOf(must(op.NewPubKey(sig.Ed25519, rp.AppendBytes(nil))))}}
	gb, err := genesis.Marshal(&g)
	if err != nil {
		t.Fatal(err)
	}
	gen := filepath.Join(t.TempDir(), "genesis.json")
	if err := os.WriteFile(gen, gb, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Dir, cfg.Genesis = filepath.Join(t.TempDir(), "state"), gen
	cfg.Anchors = []config.Anchor{{URL: "https://192.0.2.1:1"}, {URL: "https://192.0.2.2:1"}}
	cfg.Light.TrustHeight, cfg.Light.TrustHash = 1, strings.Repeat("01", 32)
	cfg.Control.Socket = filepath.Join(sock, "s")
	b, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "agent.json")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	f := &fake{}
	s, err := control.Listen(cfg.Control.Socket, f, func(uint32) bool { return true }, time.Second, 4, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	go s.Serve()
	return path, f
}

func exec(t *testing.T, in string, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := execute(args, strings.NewReader(in), &out)
	return out.String(), err
}

func TestInitIsIdempotent(t *testing.T) {
	cfg, _ := setup(t)
	first, err := exec(t, "", "init", "-config", cfg)
	if err != nil || !strings.HasPrefix(first, "node ed25519:") || !strings.Contains(first, "\nwireguard ") {
		t.Fatalf("%q %v", first, err)
	}
	again, err := exec(t, "", "init", "-config", cfg)
	if err != nil || again != first {
		t.Fatalf("init changed the keys: %q", again)
	}
}

func TestMemberInit(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "job")
	first, err := exec(t, "", "member", "init", "-dir", dir)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(first), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], "member ed25519:") || !strings.HasPrefix(lines[1], "wireguard ") {
		t.Fatalf("%q", first)
	}
	alg, raw, _ := strings.Cut(strings.TrimPrefix(lines[0], "member "), ":")
	if _, err := (genesis.Key{Alg: alg, Public: raw}).PubKey(); err != nil {
		t.Fatalf("the member key does not parse: %v", err)
	}
	if wg := strings.TrimPrefix(lines[1], "wireguard "); len(wg) != 64 {
		t.Fatalf("wireguard %q", wg)
	}
	if fi, err := os.Stat(filepath.Join(dir, memberKeys)); err != nil || fi.Mode().Perm()&0o077 != 0 {
		t.Fatalf("the key file: %v %v", fi, err)
	}
	again, err := exec(t, "", "member", "init", "-dir", dir)
	if err != nil || again != first {
		t.Fatalf("member init changed the keys: %q %v", again, err)
	}
	other, err := exec(t, "", "member", "init", "-dir", filepath.Join(t.TempDir(), "job2"))
	if err != nil || other == first {
		t.Fatalf("two jobs share keys: %q %v", other, err)
	}
	for _, args := range [][]string{{"member"}, {"member", "init"}, {"member", "run", "-dir", dir}, {"member", "init", "-dir", dir, "x"}, {"member", "init", "-config", dir}} {
		if _, err := exec(t, "", args...); err == nil {
			t.Fatalf("%v accepted", args)
		}
	}
}

func TestStatusAndSign(t *testing.T) {
	cfg, f := setup(t)
	out, err := exec(t, "", "status", "-config", cfg)
	if err != nil || !strings.Contains(out, "height 9") || !strings.Contains(out, "fresh true") || !strings.Contains(out, "relayed 2") || !strings.Contains(out, "symmetric nat true") {
		t.Fatalf("%q %v", out, err)
	}
	k, err := sig.GenerateKey(sig.Ed25519, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f.key = &k
	pub := k.Public()
	o := op.Op{ChainID: []byte("c"), NotAfter: 1 << 40, Author: must(op.NewPubKey(sig.Ed25519, pub.AppendBytes(nil))).ID(), Counter: 1, Kind: op.KindRetire}
	o.Body.Retire = op.Retire{Node: op.FactRef{Author: o.Author, Counter: 1}}
	lim := params.Default().Limits
	d, err := draft.New(&o, op.KeyID{}, &lim)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "retire.draft")
	raw := d.Append(nil)
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec(t, "n\n", "sign", file, "-config", cfg); err == nil || !strings.Contains(out, "retire") {
		t.Fatalf("signed without consent: %q %v", out, err)
	}
	if b, _ := os.ReadFile(file); !bytes.Equal(b, raw) || f.got != nil {
		t.Fatal("the draft changed without consent")
	}
	if _, err := exec(t, "y\n", "sign", file, "-config", cfg); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(file)
	back, err := draft.Decode(b, &lim)
	if err != nil || !back.Signed(0) || !bytes.Equal(f.got, raw) {
		t.Fatal("the signed draft was not written back")
	}
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	f.lies = true
	if _, err := exec(t, "", "sign", file, "-config", cfg, "-yes"); err == nil {
		t.Fatal("accepted another draft from the agent")
	}
	if b, _ := os.ReadFile(file); !bytes.Equal(b, raw) {
		t.Fatal("a lying agent's draft was written")
	}
	if _, err := exec(t, "", "sign", "-config", cfg); err == nil {
		t.Fatal("sign without a file")
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

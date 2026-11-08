package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/crn4/writ/agent/mobile"
	"github.com/crn4/writ/bundle"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

func key(t *testing.T, seed string) op.PubKey {
	t.Helper()
	s := sha256.Sum256([]byte(seed))
	k, err := sig.NewPrivateKey(sig.Ed25519, s[:])
	if err != nil {
		t.Fatal(err)
	}
	p := k.Public()
	o, err := op.NewPubKey(p.Alg(), p.AppendBytes(nil))
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func testBundle(t *testing.T) []byte {
	t.Helper()
	g := genesis.Genesis{ChainID: "writ-test", Time: uint64(time.Now().Unix()), Params: params.Default(), Threshold: 1,
		RootKeys: []genesis.Key{genesis.KeyOf(key(t, "root"))},
		Anchors:  []genesis.Anchor{{Validator: hex.EncodeToString(key(t, "validator").Bytes), Freshness: genesis.KeyOf(key(t, "freshness"))}}}
	gj, err := genesis.Marshal(&g)
	if err != nil {
		t.Fatal(err)
	}
	srv := key(t, "server")
	raw, err := bundle.Marshal(&bundle.Bundle{Version: bundle.Version, Network: "writ", Genesis: gj,
		Anchor: bundle.Anchor{URL: "https://127.0.0.1:1", Keys: []genesis.Key{genesis.KeyOf(key(t, "freshness"))}}, TrustHeight: 3, TrustHash: strings.Repeat("11", 32),
		Server: bundle.Server{Node: genesis.KeyOf(srv), Endpoint: "127.0.0.1:51820", Address: netip.AddrFrom16(dataplane.Address(g.Params.NetworkPrefix, srv.Bytes)).String(),
			Name: "server.infra.writ.internal"}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestBridge(t *testing.T) {
	b := testBundle(t)
	k, err := generate()
	if err != nil {
		t.Fatal(err)
	}
	var pub mobile.Public
	if raw, err := public(k); err != nil || json.Unmarshal(raw, &pub) != nil || !strings.HasPrefix(pub.Node, "ed25519:") || len(pub.WireGuard) != 64 {
		t.Fatalf("public %s %v", raw, err)
	}
	var info mobile.Info
	if raw, err := inspect(b, k); err != nil || json.Unmarshal(raw, &info) != nil || info.Network != "writ" || info.Address == "" {
		t.Fatalf("inspect %s %v", raw, err)
	}
	if _, err := describe(b, []byte("writ")); err == nil {
		t.Fatal("described garbage")
	}
	if _, err := sign(b, k, []byte("writ")); err == nil {
		t.Fatal("signed garbage")
	}
	addr := netip.MustParseAddr(info.Address)
	open := func(mtu int) (tun.Device, error) {
		td, _, err := netstack.CreateNetTUN([]netip.Addr{addr}, nil, mtu)
		return td, err
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, mobile.SettingsFile), []byte(`{"memory_limit": 0, "procs": 0}`), 0o600); err != nil {
		t.Fatal(err)
	}
	before := runtime.NumGoroutine()
	var st mobile.Status
	if raw, err := status(); err != nil || json.Unmarshal(raw, &st) != nil || st.Running || st.Standing != "stopped" || st.Heap == 0 {
		t.Fatalf("status before start %s %v", raw, err)
	}
	if err := start(dir, b, k, open); err != nil {
		t.Fatal(err)
	}
	if err := start(dir, b, k, open); !errors.Is(err, errRunning) {
		t.Fatalf("a second start: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 100 {
			wake()
			pathChanged()
			if _, err := status(); err != nil {
				t.Error(err)
			}
		}
	}()
	if raw, err := status(); err != nil || json.Unmarshal(raw, &st) != nil || !st.Running || st.Standing != "pending" || st.Address != info.Address {
		t.Fatalf("status %s %v", raw, err)
	}
	<-done
	if err := reset(dir); !errors.Is(err, errRunning) {
		t.Fatalf("a reset while the core runs: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "root")); err != nil {
		t.Fatalf("a refused reset removed the root: %v", err)
	}
	if err := reload(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, mobile.GatewaysFile), []byte(`{"gateways": ["01"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reload(); err == nil {
		t.Fatal("reloaded a broken route file")
	}
	stop()
	stop()
	if err := reload(); err != nil {
		t.Fatal(err)
	}
	wake()
	pathChanged()
	if raw, err := status(); err != nil || json.Unmarshal(raw, &st) != nil || st.Running {
		t.Fatalf("status after stop %s %v", raw, err)
	}
	if err := reset(dir); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"root", "ledger"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err == nil {
			t.Fatalf("reset kept %s", f)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, mobile.GatewaysFile)); err != nil {
		t.Fatalf("reset removed the chosen gateways: %v", err)
	}
	if err := start(dir, b, k, open); err != nil {
		t.Fatal(err)
	}
	stop()
	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > before+2 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > before+2 {
		buf := make([]byte, 1<<16)
		t.Fatalf("%d goroutines after stop, %d before\n%s", n, before, buf[:runtime.Stack(buf, true)])
	}
	if err := startFD(dir, b, k, 1<<20); err == nil {
		stop()
		t.Fatal("started on a descriptor that is not open")
	}
}

var (
	iosAllowed = []string{"github.com/crn4/writ/", "filippo.io/edwards25519", "github.com/hdevalence/ed25519consensus", "github.com/oasisprotocol/curve25519-voi",
		"golang.org/x/crypto/", "golang.org/x/sys/", "golang.org/x/net/", "golang.zx2c4.com/wireguard/"}
	iosBanned = []string{"cometbft", "prometheus", "goleveldb", "gogoproto", "/agent/run", "gvisor"}
)

func iosEnv(t *testing.T) []string {
	t.Helper()
	sdk, err1 := exec.Command("xcrun", "-sdk", "iphoneos", "--show-sdk-path").Output()
	clang, err2 := exec.Command("xcrun", "-sdk", "iphoneos", "-f", "clang").Output()
	if err1 != nil || err2 != nil {
		t.Skip("no iPhone SDK")
	}
	flags := "-isysroot " + strings.TrimSpace(string(sdk)) + " -arch arm64 -miphoneos-version-min=17.0"
	return append(os.Environ(), "GOOS=ios", "GOARCH=arm64", "CGO_ENABLED=1", "GOFLAGS=-p=4", "CC="+strings.TrimSpace(string(clang)),
		"CGO_CFLAGS="+flags, "CGO_LDFLAGS="+flags)
}

func goTool(t *testing.T, env []string, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", args...)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

func TestIOSArchive(t *testing.T) {
	if testing.Short() {
		t.Skip("runs the go tool")
	}
	env := iosEnv(t)
	deps := goTool(t, env, "list", "-deps", "-f", "{{if not .Standard}}{{.ImportPath}}{{end}}", ".")
	seen := 0
	for _, p := range strings.Fields(deps) {
		seen++
		ok := false
		for _, a := range iosAllowed {
			ok = ok || strings.HasPrefix(p, a) || p == strings.TrimSuffix(a, "/")
		}
		for _, b := range iosBanned {
			ok = ok && !strings.Contains(p, b)
		}
		if !ok {
			t.Errorf("the phone core depends on %s", p)
		}
	}
	if seen < 10 {
		t.Fatalf("go list named %d packages", seen)
	}
	dir := t.TempDir()
	archive := filepath.Join(dir, "writ.a")
	goTool(t, env, "build", "-buildmode=c-archive", "-trimpath", "-ldflags=-s -w", "-o", archive, ".")
	h, err := os.ReadFile(filepath.Join(dir, "writ.h"))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"WritFree", "WritKeys", "WritPublic", "WritInspect", "WritDescribe", "WritSign", "WritStart", "WritStop", "WritWake", "WritPathChanged", "WritReload", "WritStatus", "WritReset"} {
		if !strings.Contains(string(h), f+"(") {
			t.Errorf("the header has no %s", f)
		}
	}
	if strings.Contains(string(h), "WritSleep") {
		t.Error("the header has WritSleep")
	}
	stub := filepath.Join(dir, "stub.c")
	if err := os.WriteFile(stub, []byte(linkStub), 0o600); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "writ.bin")
	var cc, flags string
	for _, e := range env {
		if v, ok := strings.CutPrefix(e, "CC="); ok {
			cc = v
		}
		if v, ok := strings.CutPrefix(e, "CGO_CFLAGS="); ok {
			flags = v
		}
	}
	args := append(strings.Fields(flags), "-I"+dir, stub, archive, "-framework", "CoreFoundation", "-framework", "Security", "-lresolv", "-o", bin)
	if out, err := exec.Command(cc, args...).CombinedOutput(); err != nil {
		t.Fatalf("link: %v\n%s", err, out)
	}
	a, err1 := os.Stat(archive)
	l, err2 := os.Stat(bin)
	if err := errors.Join(err1, err2); err != nil {
		t.Fatal(err)
	}
	t.Logf("archive %d KiB, linked %d KiB", a.Size()>>10, l.Size()>>10)
	if l.Size() > maxLinked {
		t.Fatalf("the linked binary has %d bytes, more than %d", l.Size(), maxLinked)
	}
}

const (
	maxLinked = 12 << 20
	linkStub  = `#include "writ.h"
int main(void) { uint8_t *o; size_t n; WritKeys(&o, &n); WritStatus(&o, &n); WritStart(0, 0, 0, 0, 0, -1, &o, &n); WritWake(); WritPathChanged(); WritReload(&o, &n); WritStop(); WritReset(0, &o, &n); return 0; }
`
)

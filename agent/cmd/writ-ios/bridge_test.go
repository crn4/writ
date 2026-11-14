package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/crn4/writ/agent/follow"
	"github.com/crn4/writ/agent/join"
	"github.com/crn4/writ/agent/mobile"
	"github.com/crn4/writ/bundle"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/invite"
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
		Anchors: []bundle.Anchor{{URL: "https://127.0.0.1:1"}}, AnchorKeys: []genesis.Key{genesis.KeyOf(key(t, "freshness"))}, TrustHeight: 3, TrustHash: strings.Repeat("11", 32),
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
	var info mobile.Info
	if raw, err := inspect(b, k); err != nil || json.Unmarshal(raw, &info) != nil || info.Network != "writ" || info.Address == "" {
		t.Fatalf("inspect %s %v", raw, err)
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
	g := waitChange(^uint64(0), 0)
	woke := make(chan uint64, 1)
	go func() { woke <- waitChange(g, 30*time.Second) }()
	time.Sleep(100 * time.Millisecond)
	stop()
	select {
	case got := <-woke:
		if got == g {
			t.Fatal("the core's end is not a change")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a wait not woken by the core's end")
	}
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
	for _, f := range []string{"WritFree", "WritKeys", "WritInspect", "WritStart", "WritStop", "WritWake", "WritPathChanged", "WritWaitChange", "WritReload", "WritStatus", "WritReset", "WritJoinStart", "WritJoinConfirm", "WritJoinCancel"} {
		if !strings.Contains(string(h), f+"(") {
			t.Errorf("the header has no %s", f)
		}
	}
	for _, f := range []string{"WritSign", "WritDescribe", "WritPublic"} {
		if strings.Contains(string(h), f+"(") {
			t.Errorf("the header exports %s", f)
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
int main(void) { uint8_t *o; size_t n; WritKeys(&o, &n); WritStatus(&o, &n); WritStart(0, 0, 0, 0, 0, -1, &o, &n); WritWake(); WritPathChanged(); WritWaitChange(0, 0); WritReload(&o, &n); WritStop(); WritReset(0, &o, &n); return 0; }
`
)

func TestBridgeJoin(t *testing.T) {
	k, err := generate()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := joinConfirm("123456"); !errors.Is(err, errNoJoin) {
		t.Fatalf("confirm with no join: %v", err)
	}
	joinCancel()
	anchor, err := sig.GenerateKey(sig.Ed25519, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pk := anchor.Public()
	ap, _ := op.NewPubKey(pk.Alg(), pk.AppendBytes(nil))
	tk := invite.Ticket{ChainID: []byte("writ-test"), URL: "https://127.0.0.1:1", Anchor: ap, Expires: uint64(time.Now().Add(time.Minute).Unix())}
	dir := t.TempDir()
	if _, err := joinStart(dir, tk.String(), k, "phone"); err == nil || errors.Is(err, errJoining) {
		t.Fatalf("a join to a closed port: %v", err)
	}
	if _, err := joinStart(dir, tk.String(), k, "phone"); !errors.Is(err, join.ErrUsed) {
		t.Fatalf("the same invitation again: %v", err)
	}
	if _, err := joinStart(dir, "writ1:junk", k, "phone"); errors.Is(err, errJoining) || err == nil {
		t.Fatalf("a failed join left the bridge busy: %v", err)
	}
}

func TestBridgeJoinOneAtATime(t *testing.T) {
	k, err := generate()
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	anchor, _ := sig.GenerateKey(sig.Ed25519, rand.Reader)
	pk := anchor.Public()
	ap, _ := op.NewPubKey(pk.Alg(), pk.AppendBytes(nil))
	tk := invite.Ticket{ChainID: []byte("writ-test"), URL: "https://" + l.Addr().String(), Anchor: ap, Expires: uint64(time.Now().Add(time.Minute).Unix())}
	rand.Read(tk.Host[:])
	first := make(chan error, 1)
	go func() {
		_, err := joinStart(t.TempDir(), tk.String(), k, "phone")
		first <- err
	}()
	for i := 0; ; i++ {
		joinMu.Lock()
		busy := joining != nil
		joinMu.Unlock()
		if busy {
			break
		}
		if i > 200 {
			t.Fatalf("the first join never started: %v", <-first)
		}
		time.Sleep(10 * time.Millisecond)
	}
	tk2 := tk
	tk2.Host[0] ^= 1
	if _, err := joinStart(t.TempDir(), tk2.String(), k, "phone"); !errors.Is(err, errJoining) {
		t.Fatalf("a second join at once: %v", err)
	}
	joinCancel()
	select {
	case err := <-first:
		if err == nil {
			t.Fatal("a cancelled join succeeded")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("cancel did not stop the join")
	}
}

func TestBridgeConfirmOnce(t *testing.T) {
	cancelled := false
	st := &joinState{cancel: func() { cancelled = true }, j: &mobile.Joining{}, confirming: true}
	joinMu.Lock()
	joining = st
	joinMu.Unlock()
	defer func() {
		joinMu.Lock()
		joining = nil
		joinMu.Unlock()
	}()
	got := make(chan error, 1)
	go func() {
		_, err := joinConfirm("123456")
		got <- err
	}()
	select {
	case err := <-got:
		if !errors.Is(err, errNoJoin) || cancelled {
			t.Fatalf("a second confirm: %v, cancelled %v", err, cancelled)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a second confirm waits on the first")
	}
	joinMu.Lock()
	kept := joining == st
	joinMu.Unlock()
	if !kept {
		t.Fatal("a second confirm dropped the join in progress")
	}
}

func TestJoinCodesJSON(t *testing.T) {
	raw, err := json.Marshal(joinCodes{Device: "123456", Host: "654321"})
	if err != nil || string(raw) != `{"device":"123456","host":"654321"}` {
		t.Fatalf("%s %v", raw, err)
	}
}

func TestWaitChangeWithoutACore(t *testing.T) {
	mu.Lock()
	c := core
	mu.Unlock()
	if c != nil {
		t.Skip("a core is running")
	}
	start := time.Now()
	if waitChange(7, 0) != 7 || time.Since(start) > 50*time.Millisecond {
		t.Fatal("a wait without time")
	}
	start = time.Now()
	if waitChange(7, 40*time.Millisecond) != 7 || time.Since(start) < 40*time.Millisecond {
		t.Fatal("a wait without a core did not wait")
	}
}

func TestCoded(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{nil, ""},
		{bundle.ErrVersion1, "[package] "},
		{fmt.Errorf("start: %w", bundle.ErrInvalid), "[package] "},
		{follow.ErrExpired, "[expired] "},
		{errors.New("no tun"), "[failed] "},
	} {
		got := coded(c.err)
		if c.want == "" && got != nil || c.want != "" && (got == nil || !strings.HasPrefix(got.Error(), c.want) || !errors.Is(got, c.err)) {
			t.Errorf("%v: %v", c.err, got)
		}
	}
}

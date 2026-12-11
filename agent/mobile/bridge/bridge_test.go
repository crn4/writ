package bridge

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/crn4/writ/agent/join"
	"github.com/crn4/writ/agent/mobile"
	"github.com/crn4/writ/bundle"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/follow"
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
	k, err := Keys()
	if err != nil {
		t.Fatal(err)
	}
	var info mobile.Info
	if raw, err := Inspect(b, k); err != nil || json.Unmarshal(raw, &info) != nil || info.Network != "writ" || info.Address == "" {
		t.Fatalf("inspect %s %v", raw, err)
	}
	addr := netip.MustParseAddr(info.Address)
	open := func(mtu int) (tun.Device, error) {
		td, _, err := netstack.CreateNetTUN([]netip.Addr{addr}, nil, mtu)
		return td, err
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, mobile.SettingsFile), []byte(`{"memory_limit": 0, "procs": 0, "snapshot": false}`), 0o600); err != nil {
		t.Fatal(err)
	}
	before := runtime.NumGoroutine()
	var st mobile.Status
	if raw, err := Status(); err != nil || json.Unmarshal(raw, &st) != nil || st.Running || st.Standing != "stopped" || st.Heap == 0 {
		t.Fatalf("status before start %s %v", raw, err)
	}
	if err := Start(dir, b, k, open); err != nil {
		t.Fatal(err)
	}
	if err := Start(dir, b, k, open); !errors.Is(err, errRunning) {
		t.Fatalf("a second start: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 100 {
			Wake()
			PathChanged()
			if _, err := Status(); err != nil {
				t.Error(err)
			}
		}
	}()
	if raw, err := Status(); err != nil || json.Unmarshal(raw, &st) != nil || !st.Running || st.Standing != "pending" || st.Address != info.Address {
		t.Fatalf("status %s %v", raw, err)
	}
	<-done
	if err := Reset(dir); !errors.Is(err, errRunning) {
		t.Fatalf("a reset while the core runs: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "root")); err != nil {
		t.Fatalf("a refused reset removed the root: %v", err)
	}
	if err := Reload(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, mobile.GatewaysFile), []byte(`{"gateways": ["01"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Reload(); err == nil {
		t.Fatal("reloaded a broken route file")
	}
	g := WaitChange(^uint64(0), 0)
	woke := make(chan uint64, 1)
	go func() { woke <- WaitChange(g, 30*time.Second) }()
	time.Sleep(100 * time.Millisecond)
	Stop()
	select {
	case got := <-woke:
		if got == g {
			t.Fatal("the core's end is not a change")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a wait not woken by the core's end")
	}
	Stop()
	if err := Reload(); err != nil {
		t.Fatal(err)
	}
	Wake()
	PathChanged()
	if raw, err := Status(); err != nil || json.Unmarshal(raw, &st) != nil || st.Running {
		t.Fatalf("status after stop %s %v", raw, err)
	}
	if err := Reset(dir); err != nil {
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
	if err := Start(dir, b, k, open); err != nil {
		t.Fatal(err)
	}
	Stop()
	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > before+2 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > before+2 {
		buf := make([]byte, 1<<16)
		t.Fatalf("%d goroutines after stop, %d before\n%s", n, before, buf[:runtime.Stack(buf, true)])
	}
}

func TestBridgeJoin(t *testing.T) {
	k, err := Keys()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := JoinConfirm("123456"); !errors.Is(err, errNoJoin) {
		t.Fatalf("confirm with no join: %v", err)
	}
	JoinCancel()
	anchor, err := sig.GenerateKey(sig.Ed25519, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pk := anchor.Public()
	ap, _ := op.NewPubKey(pk.Alg(), pk.AppendBytes(nil))
	tk := invite.Ticket{ChainID: []byte("writ-test"), URL: "https://127.0.0.1:1", Anchor: ap, Expires: uint64(time.Now().Add(time.Minute).Unix())}
	dir := t.TempDir()
	if _, err := JoinStart(dir, tk.String(), k, "phone", invite.IOS); err == nil || errors.Is(err, errJoining) {
		t.Fatalf("a join to a closed port: %v", err)
	}
	if _, err := JoinStart(dir, tk.String(), k, "phone", invite.IOS); !errors.Is(err, join.ErrUsed) {
		t.Fatalf("the same invitation again: %v", err)
	}
	if _, err := JoinStart(dir, "writ1:junk", k, "phone", invite.IOS); errors.Is(err, errJoining) || err == nil {
		t.Fatalf("a failed join left the bridge busy: %v", err)
	}
}

func TestBridgeJoinOneAtATime(t *testing.T) {
	k, err := Keys()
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
		_, err := JoinStart(t.TempDir(), tk.String(), k, "phone", invite.IOS)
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
	if _, err := JoinStart(t.TempDir(), tk2.String(), k, "phone", invite.IOS); !errors.Is(err, errJoining) {
		t.Fatalf("a second join at once: %v", err)
	}
	JoinCancel()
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
		_, err := JoinConfirm("123456")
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

func TestWaitChangeEndsWhenACoreStarts(t *testing.T) {
	b := testBundle(t)
	k, err := Keys()
	if err != nil {
		t.Fatal(err)
	}
	var info mobile.Info
	if raw, err := Inspect(b, k); err != nil || json.Unmarshal(raw, &info) != nil {
		t.Fatalf("inspect %s %v", raw, err)
	}
	addr := netip.MustParseAddr(info.Address)
	open := func(mtu int) (tun.Device, error) {
		td, _, err := netstack.CreateNetTUN([]netip.Addr{addr}, nil, mtu)
		return td, err
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, mobile.SettingsFile), []byte(`{"memory_limit": 0, "procs": 0, "snapshot": false}`), 0o600); err != nil {
		t.Fatal(err)
	}
	woke := make(chan uint64, 1)
	go func() { woke <- WaitChange(5, 30*time.Second) }()
	time.Sleep(100 * time.Millisecond)
	start := time.Now()
	if err := Start(dir, b, k, open); err != nil {
		t.Fatal(err)
	}
	defer Stop()
	select {
	case got := <-woke:
		if got == 5 {
			t.Fatal("a wait woken by a start reports no change")
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("a wait without a core slept through a start (%v)", time.Since(start))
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
	if WaitChange(7, 0) != 7 || time.Since(start) > 50*time.Millisecond {
		t.Fatal("a wait without time")
	}
	start = time.Now()
	if WaitChange(7, 40*time.Millisecond) != 7 || time.Since(start) < 40*time.Millisecond {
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
		got := Coded(c.err)
		if c.want == "" && got != nil || c.want != "" && (got == nil || !strings.HasPrefix(got.Error(), c.want) || !errors.Is(got, c.err)) {
			t.Errorf("%v: %v", c.err, got)
		}
	}
}

func TestBridgeSystemDNS(t *testing.T) {
	b := testBundle(t)
	k, err := Keys()
	if err != nil {
		t.Fatal(err)
	}
	var info mobile.Info
	if raw, err := Inspect(b, k); err != nil || json.Unmarshal(raw, &info) != nil || info.VirtualDNS == "" {
		t.Fatalf("inspect %s %v", raw, err)
	}
	addr := netip.MustParseAddr(info.Address)
	open := func(mtu int) (tun.Device, error) {
		td, _, err := netstack.CreateNetTUN([]netip.Addr{addr}, nil, mtu)
		return td, err
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, mobile.SettingsFile), []byte(`{"memory_limit": 0, "procs": 0, "snapshot": false}`), 0o600); err != nil {
		t.Fatal(err)
	}
	status := func() mobile.Status {
		t.Helper()
		var st mobile.Status
		raw, err := Status()
		if err != nil || json.Unmarshal(raw, &st) != nil {
			t.Fatalf("status %s %v", raw, err)
		}
		return st
	}
	defer SystemDNS(nil)
	SystemDNS([]string{"::1", "192.0.2.1"})
	if err := Start(dir, b, k, open); err != nil {
		t.Fatal(err)
	}
	defer Stop()
	st := status()
	if st.DNS != "system" || len(st.DNSServers) != 1 || st.DNSServers[0] != "192.0.2.1" || st.DNSAddress != info.VirtualDNS {
		t.Fatalf("after a start: %s %v %s, inspect %s", st.DNS, st.DNSServers, st.DNSAddress, info.VirtualDNS)
	}
	SystemDNS([]string{"198.51.100.7", "2001:db8::53"})
	if st := status(); st.DNS != "system" || len(st.DNSServers) != 2 || st.DNSServers[0] != "198.51.100.7" {
		t.Fatalf("a new list: %s %v", st.DNS, st.DNSServers)
	}
	gateways := filepath.Join(dir, mobile.GatewaysFile)
	for _, c := range []struct {
		name string
		file string
		ok   bool
		want string
	}{
		{"a gateway chosen", `{"gateways": ["` + strings.Repeat("ab", len(op.KeyID{})) + `"]}`, true, "server"},
		{"none chosen", `{"gateways": []}`, true, "system"},
		{"a refused file", `{"gateways": ["01"]}`, false, "server"},
		{"no file", "", true, "system"},
	} {
		if c.file == "" {
			os.Remove(gateways)
		} else if err := os.WriteFile(gateways, []byte(c.file), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := Reload(); (err == nil) != c.ok {
			t.Fatalf("%s: reload %v", c.name, err)
		}
		if st := status(); st.DNS != c.want {
			t.Fatalf("%s: dns %s %v", c.name, st.DNS, st.DNSServers)
		}
	}
	SystemDNS([]string{"127.0.0.1", "ff02::1"})
	if st := status(); st.DNS != "server" {
		t.Fatalf("only unusable resolvers: %s %v", st.DNS, st.DNSServers)
	}
	SystemDNS(nil)
	if st := status(); st.DNS != "server" {
		t.Fatalf("an empty list: %s", st.DNS)
	}
}

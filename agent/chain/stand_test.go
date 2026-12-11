//go:build stand && linux

package chain

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	cmtcfg "github.com/cometbft/cometbft/config"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/anchor"
	"github.com/crn4/writ/draft"
	"github.com/crn4/writ/gate"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/internal/proctest"
	"github.com/crn4/writ/keyfile"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/roster"
	"github.com/crn4/writ/sig"
)

const (
	standPrefix = "10.214.0."
	standChain  = "writ-roster-stand"
	relayPort   = 26662
)

type standAnchor struct {
	ns, home, id string
	ip           netip.Addr
	p2p, rpc, sv int
	anchor       genesis.Anchor
	proc         *exec.Cmd
}

func (a *standAnchor) at(port int) string { return netip.AddrPortFrom(a.ip, uint16(port)).String() }
func (a *standAnchor) url() string        { return "https://" + a.at(a.sv) }

type rosterStand struct {
	t       *testing.T
	anchor  string
	writ    string
	cli     string
	pass    string
	root    sig.PrivateKey
	gfile   string
	anchors []*standAnchor
}

func standCmd(t *testing.T, name string, args ...string) {
	t.Helper()
	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		t.Fatalf("%s %q: %v\n%s", name, args, err, out)
	}
}

func binary(t *testing.T, env, pkg, dir string) string {
	t.Helper()
	if b := os.Getenv(env); b != "" {
		return b
	}
	out := filepath.Join(t.TempDir(), filepath.Base(pkg))
	cmd := exec.Command("go", "build", "-o", out, pkg)
	cmd.Dir, cmd.Stdout, cmd.Stderr = dir, os.Stderr, os.Stderr
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	return out
}

func newRosterStand(t *testing.T, n int) *rosterStand {
	if os.Geteuid() != 0 {
		t.Skip("needs root for network namespaces")
	}
	s := &rosterStand{t: t, anchor: binary(t, "WRIT_ANCHOR_BIN", "github.com/crn4/writ/cmd/writ-anchor", "."), writ: binary(t, "WRIT_BIN", "github.com/crn4/writ/cmd/writ", ".")}
	tag := fmt.Sprintf("%05d", os.Getpid()%100000)
	bridge := "wrb" + tag
	standCmd(t, "ip", "link", "add", bridge, "type", "bridge")
	t.Cleanup(func() { exec.Command("ip", "link", "del", bridge).Run() })
	standCmd(t, "ip", "addr", "add", standPrefix+"254/24", "dev", bridge)
	standCmd(t, "ip", "link", "set", bridge, "up")
	tn := anchor.Testnet{Dir: t.TempDir(), Anchors: n}
	keys, err := tn.Keys()
	if err != nil {
		t.Fatal(err)
	}
	for i := range n {
		ns, veth, peer := fmt.Sprintf("wrn%s-%d", tag, i), fmt.Sprintf("wrv%s%d", tag, i), fmt.Sprintf("wrp%s%d", tag, i)
		standCmd(t, "ip", "netns", "add", ns)
		t.Cleanup(func() {
			exec.Command("ip", "link", "del", veth).Run()
			exec.Command("ip", "netns", "del", ns).Run()
		})
		standCmd(t, "ip", "link", "add", veth, "type", "veth", "peer", "name", peer, "netns", ns)
		standCmd(t, "ip", "link", "set", veth, "master", bridge, "up")
		standCmd(t, "ip", "-n", ns, "addr", "add", fmt.Sprintf("%s%d/24", standPrefix, i+1), "dev", peer)
		standCmd(t, "ip", "-n", ns, "link", "set", peer, "up")
		standCmd(t, "ip", "-n", ns, "link", "set", "lo", "up")
		s.anchors = append(s.anchors, &standAnchor{ns: ns, home: tn.Home(i), id: string(tn.NodeIDs()[i]), anchor: keys[i],
			ip: netip.MustParseAddr(fmt.Sprintf("%s%d", standPrefix, i+1)), p2p: 26656, rpc: 26657, sv: 26660})
	}
	if s.root, err = sig.GenerateKey(sig.Ed25519, rand.Reader); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, a := range s.anchors {
			s.kill(a)
		}
		if t.Failed() {
			for _, a := range s.anchors {
				if b, err := os.ReadFile(filepath.Join(a.home, "anchor.log")); err == nil {
					lines := strings.Split(string(b), "\n")
					t.Logf("%s log tail:\n%s", a.home, strings.Join(lines[max(len(lines)-30, 0):], "\n"))
				}
			}
		}
	})
	return s
}

func rootPub(k *sig.PrivateKey) op.PubKey {
	p := k.Public()
	o, _ := op.NewPubKey(p.Alg(), p.AppendBytes(nil))
	return o
}

func (s *rosterStand) genesis(first int) genesis.Genesis {
	s.t.Helper()
	g := genesis.Genesis{ChainID: standChain, Time: uint64(time.Now().Unix()), Params: params.Default(), Threshold: 1,
		RootKeys: []genesis.Key{genesis.KeyOf(rootPub(&s.root))}, Anchors: []genesis.Anchor{s.anchors[first].anchor}}
	doc, err := anchor.CometGenesis(&g)
	if err != nil {
		s.t.Fatal(err)
	}
	for _, a := range s.anchors {
		cfg := cmtcfg.DefaultConfig()
		cfg.SetRoot(a.home)
		if err := doc.SaveAs(cfg.GenesisFile()); err != nil {
			s.t.Fatal(err)
		}
	}
	b, err := genesis.Marshal(&g)
	if err != nil {
		s.t.Fatal(err)
	}
	s.gfile = filepath.Join(s.t.TempDir(), "writ-genesis.json")
	if err := os.WriteFile(s.gfile, b, 0o644); err != nil {
		s.t.Fatal(err)
	}
	return g
}

func (s *rosterStand) tune(a *standAnchor, edit func(*anchor.NodeConfig)) {
	s.t.Helper()
	nc, err := anchor.LoadNodeConfig(a.home)
	if err != nil {
		nc = anchor.DefaultNodeConfig(a.home)
	}
	nc.RPC = "tcp://" + a.at(a.rpc)
	nc.CommitTimeoutMS, nc.App.RenewalSeconds, nc.RedialSeconds = 300, 1, 2
	if edit != nil {
		edit(&nc)
	}
	if err := anchor.SaveNodeConfig(a.home, &nc); err != nil {
		s.t.Fatal(err)
	}
}

func (s *rosterStand) start(a *standAnchor) {
	s.t.Helper()
	cmd := exec.Command("ip", "netns", "exec", a.ns, s.anchor, "run", a.home)
	cmd.Env = append(os.Environ(), "GOMAXPROCS=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	proctest.Child(cmd)
	logf, err := os.OpenFile(filepath.Join(a.home, "anchor.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		s.t.Fatal(err)
	}
	cmd.Stdout, cmd.Stderr = logf, logf
	err = cmd.Start()
	logf.Close()
	if err != nil {
		s.t.Fatal(err)
	}
	a.proc = cmd
}

func (s *rosterStand) kill(a *standAnchor) {
	if a.proc != nil {
		syscall.Kill(-a.proc.Process.Pid, syscall.SIGKILL)
		a.proc.Wait()
		a.proc = nil
	}
}

func (s *rosterStand) rpc(a *standAnchor, method string, out any) error {
	c := &http.Client{Timeout: 15 * time.Second}
	res, err := c.Get("http://" + a.at(a.rpc) + "/" + method)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return err
	}
	var env struct {
		Result json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(b, &env); err != nil || env.Result == nil {
		return fmt.Errorf("%s: %s", method, b)
	}
	return json.Unmarshal(env.Result, out)
}

func (s *rosterStand) height(a *standAnchor) int64 {
	var st struct {
		SyncInfo struct {
			Height int64 `json:"latest_block_height,string"`
		} `json:"sync_info"`
	}
	if s.rpc(a, "status", &st) != nil {
		return 0
	}
	return st.SyncInfo.Height
}

func (s *rosterStand) waitHeight(a *standAnchor, h int64, within time.Duration) {
	s.t.Helper()
	deadline := time.Now().Add(within)
	for s.height(a) < h {
		if time.Now().After(deadline) {
			s.t.Fatalf("%s at height %d, want %d", a.home, s.height(a), h)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func (s *rosterStand) blockHash(a *standAnchor, h int64) string {
	s.t.Helper()
	var b struct {
		ID struct {
			Hash string `json:"hash"`
		} `json:"block_id"`
	}
	if err := s.rpc(a, fmt.Sprintf("block?height=%d", h), &b); err != nil {
		s.t.Fatal(err)
	}
	return strings.ToLower(b.ID.Hash)
}

func (s *rosterStand) upgrade(a *standAnchor) {
	s.t.Helper()
	now := uint64(time.Now().Unix())
	T := now + 12
	o := op.Op{ChainID: []byte(standChain), Counter: 1, NotAfter: now + params.Day, Kind: op.KindUpgrade}
	o.Body.Upgrade = op.Upgrade{Version: 1, At: T}
	lim := params.Default().Limits
	d, err := draft.New(&o, op.KeyID{}, &lim)
	if err != nil {
		s.t.Fatal(err)
	}
	if err := d.SignRoot(&s.root, 0, 1, rand.Reader); err != nil {
		s.t.Fatal(err)
	}
	tx, err := d.AppendEnvelope(nil, 1)
	if err != nil {
		s.t.Fatal(err)
	}
	var res struct {
		CheckTx struct {
			Code int `json:"code"`
		} `json:"check_tx"`
		TxResult struct {
			Code int    `json:"code"`
			Log  string `json:"log"`
		} `json:"tx_result"`
	}
	if err := s.rpc(a, "broadcast_tx_commit?tx=0x"+hex.EncodeToString(tx), &res); err != nil || res.CheckTx.Code != 0 || res.TxResult.Code != 0 {
		s.t.Fatalf("Upgrade: %v %+v", err, res)
	}
	for time.Now().Unix() <= int64(T)+1 {
		time.Sleep(200 * time.Millisecond)
	}
	s.waitHeight(a, s.height(a)+2, 30*time.Second)
}

func (s *rosterStand) initCLI() {
	s.t.Helper()
	s.cli = s.t.TempDir()
	s.pass = filepath.Join(s.cli, "pass")
	if err := os.WriteFile(s.pass, []byte("pw\n"), 0o600); err != nil {
		s.t.Fatal(err)
	}
	b, err := keyfile.Seal(&s.root, []byte("pw"), keyfile.KDF{Time: 1, MemoryKiB: 8 << 10, Threads: 1}, rand.Reader)
	if err != nil {
		s.t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(s.cli, "keys"), 0o700); err != nil {
		s.t.Fatal(err)
	}
	if err := keyfile.Write(filepath.Join(s.cli, "keys", "owner.key"), b); err != nil {
		s.t.Fatal(err)
	}
}

func (s *rosterStand) run(args ...string) (string, error) {
	cmd := exec.Command(s.writ, args...)
	cmd.Env = append(os.Environ(), "WRIT_HOME="+s.cli, "WRIT_PASSPHRASE_FILE="+s.pass)
	out, err := cmd.CombinedOutput()
	s.t.Logf("writ %s:\n%s", strings.Join(args[:min(2, len(args))], " "), out)
	return string(out), err
}

func (s *rosterStand) must(args ...string) string {
	s.t.Helper()
	out, err := s.run(args...)
	if err != nil {
		s.t.Fatalf("writ %q: %v", args, err)
	}
	return out
}

func (s *rosterStand) join(a *standAnchor, peers ...*standAnchor) string {
	s.t.Helper()
	spec := s.initJoin(a, peers...)
	s.serve(a)
	return spec
}

func (s *rosterStand) initJoin(a *standAnchor, peers ...*standAnchor) string {
	s.t.Helper()
	h := s.height(peers[0])
	if h < 2 {
		s.waitHeight(peers[0], 2, 30*time.Second)
		h = s.height(peers[0])
	}
	trust := fmt.Sprintf("%d:%s", h, s.blockHash(peers[0], h))
	cfg := cmtcfg.DefaultConfig()
	cfg.SetRoot(a.home)
	os.Remove(cfg.GenesisFile())
	var ps, pulse []string
	for _, p := range peers {
		ps, pulse = append(ps, p.id+"@"+p.at(p.p2p)), append(pulse, p.url())
	}
	out, err := exec.Command(s.anchor, "init", a.home, "-join", "-trust", trust, "-endpoint", a.at(a.sv), "-genesis", s.gfile,
		"-peers", strings.Join(ps, ","), "-pulse-peers", strings.Join(pulse, ","),
		"-p2p", "tcp://"+a.at(a.p2p), "-rpc", fmt.Sprintf("tcp://127.0.0.1:%d", a.rpc),
		"-service", "tcp://"+a.at(a.sv), "-reflect", "udp://"+a.at(a.sv)).CombinedOutput()
	if err != nil {
		s.t.Fatalf("init -join: %v\n%s", err, out)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	at := slices.IndexFunc(lines, func(l string) bool { return strings.HasPrefix(l, "writ anchor add ") })
	spec, ok := "", at >= 0
	if ok {
		spec = strings.TrimPrefix(lines[at], "writ anchor add ")
	}
	if !ok {
		s.t.Fatalf("init -join printed %q", out)
	}
	if !strings.Contains(string(out), "started from a snapshot at height") {
		s.t.Fatalf("init -join did not start from a snapshot:\n%s", out)
	}
	if strings.Contains(string(out), "warning:") {
		s.t.Fatalf("init -join warned with every other anchor answering:\n%s", out)
	}
	s.t.Logf("%s: %s", a.home, strings.Join(lines, " | "))
	return spec
}

func (s *rosterStand) serve(a *standAnchor) {
	s.t.Helper()
	s.tune(a, nil)
	s.start(a)
	deadline := time.Now().Add(30 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp", a.at(a.sv), time.Second)
		if err == nil {
			conn.Close()
			return
		}
		if time.Now().After(deadline) {
			s.t.Fatalf("%s serves nothing: %v", a.home, err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

type watched struct {
	mu     sync.Mutex
	roster *roster.Roster
	tries  []gate.Try
	fresh  atomic.Bool
	stale  atomic.Int64
	once   atomic.Bool
}

func (w *watched) list() *roster.Roster {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.roster
}

func watch(t *testing.T, ctx context.Context, p Params) (*watched, chan struct{}) {
	t.Helper()
	ch, err := Open(context.Background(), p, slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})))
	if err != nil {
		t.Fatal(err)
	}
	w := &watched{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			ch.Step(sctx)
			cancel()
			if ch.Gate.Due(ch.Ledger.Height()) {
				if keys, err := gate.Anchors(ch.Ledger.State()); err == nil {
					ch.Round(ctx, keys, ch.Ledger.Height)
				}
			}
			fresh := ch.Gate.Fresh()
			if fresh {
				w.once.Store(true)
			} else if w.once.Load() {
				w.stale.Add(1)
			}
			w.fresh.Store(fresh)
			w.mu.Lock()
			w.roster = ch.Roster()
			w.tries = ch.Gate.Tries(w.tries)
			w.mu.Unlock()
			select {
			case <-ctx.Done():
			case <-time.After(300 * time.Millisecond):
			}
		}
	}()
	return w, done
}

func (w *watched) counted(url string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	i := slices.IndexFunc(w.tries, func(t gate.Try) bool { return t.Name == url })
	return i >= 0 && w.tries[i].OK != 0
}

func (w *watched) named(url string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.ContainsFunc(w.tries, func(t gate.Try) bool { return t.Name == url })
}

func (w *watched) await(t *testing.T, what string, within time.Duration, ok func(r *roster.Roster) bool) {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		if r := w.list(); r != nil && ok(r) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: not within %v; the client's anchors %+v", what, within, w.list())
		}
		time.Sleep(300 * time.Millisecond)
	}
}

func TestClientWithOnlyTheGenesisAnchorFollowsTheSet(t *testing.T) {
	s := newRosterStand(t, 3)
	a, b, d := s.anchors[0], s.anchors[1], s.anchors[2]
	s.genesis(0)
	s.tune(a, func(nc *anchor.NodeConfig) {
		nc.P2P, nc.Service, nc.Reflect = "tcp://"+a.at(a.p2p), "tcp://"+a.at(a.sv), "udp://"+a.at(a.sv)
	})
	s.start(a)
	s.waitHeight(a, 2, 60*time.Second)
	s.upgrade(a)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	light := config.Default().Light
	light.TrustHeight, light.TrustHash, light.Snapshot = 1, s.blockHash(a, 1), false
	w, done := watch(t, ctx, Params{Genesis: s.gfile, Dir: t.TempDir(), Anchors: []config.Anchor{{URL: a.url(), Reflect: a.at(a.sv), Relay: a.at(relayPort)}},
		RelayPort: relayPort, Light: light, Freshness: config.Freshness{TTL: config.Duration(8 * time.Second), Slack: config.Duration(12 * time.Second),
			Timeout: config.Duration(2 * time.Second), Lag: config.Duration(8 * time.Second), Window: config.Duration(time.Minute), PPM: 100, LogEvery: config.Duration(time.Minute)}})
	defer func() {
		cancel()
		<-done
	}()
	deadline := time.Now().Add(60 * time.Second)
	for !w.fresh.Load() {
		if time.Now().After(deadline) {
			t.Fatal("the client is not fresh with the genesis anchor")
		}
		time.Sleep(300 * time.Millisecond)
	}
	s.initCLI()
	cfg := cmtcfg.DefaultConfig()
	cfg.SetRoot(a.home)
	s.must("chain", "init", "-genesis", cfg.GenesisFile(), "-rpc", a.url())
	reach := func(r *roster.Roster, x *standAnchor) bool {
		return slices.Contains(r.URLs(), x.url()) && slices.Contains(r.Reflectors(), netip.MustParseAddrPort(x.at(x.sv))) &&
			slices.Contains(r.Relays(), netip.MustParseAddrPort(x.at(relayPort)))
	}
	specB := s.join(b, a)
	s.must("anchor", "add", specB, "-key", "owner", "-wait", "2m")
	w.await(t, "the client takes the second anchor from the state", 60*time.Second, func(r *roster.Roster) bool { return reach(r, a) && reach(r, b) && r.Ignored == 0 })
	w.await(t, "the client counts an answer of the second anchor", 90*time.Second, func(*roster.Roster) bool { return w.counted(b.url()) })
	specD := s.initJoin(d, a, b)
	added := make(chan error, 1)
	var addDone sync.WaitGroup
	addDone.Add(1)
	t.Cleanup(addDone.Wait)
	go func() {
		defer addDone.Done()
		out, err := s.run("anchor", "add", specD, "-key", "owner", "-wait", "2m")
		if err == nil && !strings.Contains(out, "to start") {
			err = fmt.Errorf("anchor add did not wait for the new anchor to start:\n%s", out)
		}
		added <- err
	}()
	time.Sleep(15 * time.Second)
	s.serve(d)
	if err := <-added; err != nil {
		t.Fatalf("anchor add before the new anchor runs: %v", err)
	}
	w.await(t, "the client takes the third anchor from the state", 60*time.Second, func(r *roster.Roster) bool { return reach(r, a) && reach(r, b) && reach(r, d) })
	w.await(t, "the client counts an answer of the third anchor", 90*time.Second, func(*roster.Roster) bool { return w.counted(d.url()) })
	s.must("anchor", "remove", strings.Split(specD, ":")[0], "-key", "owner")
	w.await(t, "the client drops the removed anchor", 60*time.Second, func(r *roster.Roster) bool {
		return reach(r, a) && reach(r, b) && !slices.Contains(r.URLs(), d.url())
	})
	w.await(t, "the removed anchor leaves the client's status", 30*time.Second, func(*roster.Roster) bool { return !w.named(d.url()) && w.named(b.url()) })
	time.Sleep(20 * time.Second)
	list := s.must("anchor", "list")
	if strings.Count(list, "\nanchor ") != 2 {
		t.Fatalf("list:\n%s", list)
	}
	top := s.height(a)
	s.waitHeight(b, top+3, 30*time.Second)
	if out, err := s.run("anchor", "remove", strings.Split(s.anchors[0].anchor.Validator, ":")[0], "-key", "owner"); err == nil || !strings.Contains(out, "no mature anchor") {
		t.Fatalf("removing the only mature anchor: %v\n%s", err, out)
	}
	if !w.fresh.Load() || w.stale.Load() != 0 {
		t.Fatalf("the client went stale %d times through the changes", w.stale.Load())
	}
}

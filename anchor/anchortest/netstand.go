//go:build stand && linux

package anchortest

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	cmtcfg "github.com/cometbft/cometbft/config"

	"github.com/crn4/writ/anchor"
	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/draft"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/internal/proctest"
	"github.com/crn4/writ/keyfile"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
)

const (
	NetChain       = "writ-roster-stand"
	RelayPort      = 26662
	ReplacePulse   = 5 * time.Second
	replaceRenewal = 3600
)

type NetAnchor struct {
	NS, Home, ID string
	Bin          string
	IP           netip.Addr
	P2P, RPC, SV int
	Anchor       genesis.Anchor
	Proc         *exec.Cmd
}

func (a *NetAnchor) At(port int) string { return netip.AddrPortFrom(a.IP, uint16(port)).String() }
func (a *NetAnchor) URL() string        { return "https://" + a.At(a.SV) }

type NetStand struct {
	T       *testing.T
	Bin     string
	Writ    string
	CLI     string
	Pass    string
	Root    sig.PrivateKey
	GFile   string
	Prefix  string
	Anchors []*NetAnchor
	Names   []string
	Keys    []fresh.Anchor
	TLS     *tls.Config
	counter uint64
}

func netCmd(t *testing.T, name string, args ...string) {
	t.Helper()
	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		t.Fatalf("%s %q: %v\n%s", name, args, err, out)
	}
}

func binary(t *testing.T, env, pkg string) string {
	t.Helper()
	if b := os.Getenv(env); b != "" {
		return b
	}
	out := filepath.Join(t.TempDir(), filepath.Base(pkg))
	cmd := exec.Command("go", "build", "-o", out, pkg)
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	return out
}

func NewNetStand(t *testing.T, n int, subnet byte) *NetStand {
	if os.Geteuid() != 0 {
		t.Skip("needs root for network namespaces")
	}
	s := &NetStand{T: t, Bin: binary(t, "WRIT_ANCHOR_BIN", "github.com/crn4/writ/cmd/writ-anchor"), Prefix: fmt.Sprintf("10.214.%d.", subnet)}
	tag := fmt.Sprintf("%05d", os.Getpid()%100000)
	bridge := "wrb" + tag
	netCmd(t, "ip", "link", "add", bridge, "type", "bridge")
	t.Cleanup(func() { exec.Command("ip", "link", "del", bridge).Run() })
	netCmd(t, "ip", "addr", "add", s.Prefix+"254/24", "dev", bridge)
	netCmd(t, "ip", "link", "set", bridge, "up")
	tn := anchor.Testnet{Dir: t.TempDir(), Anchors: n}
	keys, err := tn.Keys()
	if err != nil {
		t.Fatal(err)
	}
	for i := range n {
		ns, veth, peer := fmt.Sprintf("wrn%s-%d", tag, i), fmt.Sprintf("wrv%s%d", tag, i), fmt.Sprintf("wrp%s%d", tag, i)
		netCmd(t, "ip", "netns", "add", ns)
		t.Cleanup(func() {
			exec.Command("ip", "link", "del", veth).Run()
			exec.Command("ip", "netns", "del", ns).Run()
		})
		netCmd(t, "ip", "link", "add", veth, "type", "veth", "peer", "name", peer, "netns", ns)
		netCmd(t, "ip", "link", "set", veth, "master", bridge, "up")
		netCmd(t, "ip", "-n", ns, "addr", "add", fmt.Sprintf("%s%d/24", s.Prefix, i+1), "dev", peer)
		netCmd(t, "ip", "-n", ns, "link", "set", peer, "up")
		netCmd(t, "ip", "-n", ns, "link", "set", "lo", "up")
		s.Anchors = append(s.Anchors, &NetAnchor{NS: ns, Home: tn.Home(i), ID: string(tn.NodeIDs()[i]), Anchor: keys[i],
			IP: netip.MustParseAddr(fmt.Sprintf("%s%d", s.Prefix, i+1)), P2P: 26656, RPC: 26657, SV: 26660})
	}
	if s.Root, err = sig.GenerateKey(sig.Ed25519, rand.Reader); err != nil {
		t.Fatal(err)
	}
	for i, a := range s.Anchors {
		s.Names = append(s.Names, fmt.Sprintf("%c", 'A'+i))
		pk, err := a.Anchor.Freshness.PubKey()
		if err != nil {
			t.Fatal(err)
		}
		k, err := sig.ParsePublicKey(pk.Alg, pk.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		s.Keys = append(s.Keys, fresh.Anchor{ID: pk.ID(), Key: k})
	}
	s.TLS = anchortls.Client([]byte(NetChain), func() ([]fresh.Anchor, error) { return s.Keys, nil }, time.Now)
	t.Cleanup(func() {
		for _, a := range s.Anchors {
			s.Kill(a)
		}
		if t.Failed() {
			for _, a := range s.Anchors {
				if b, err := os.ReadFile(filepath.Join(a.Home, "anchor.log")); err == nil {
					lines := strings.Split(string(b), "\n")
					t.Logf("%s log tail:\n%s", a.Home, strings.Join(lines[max(len(lines)-30, 0):], "\n"))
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

func (s *NetStand) writeGenesis(g *genesis.Genesis) {
	s.T.Helper()
	doc, err := anchor.CometGenesis(g)
	if err != nil {
		s.T.Fatal(err)
	}
	for _, a := range s.Anchors {
		cfg := cmtcfg.DefaultConfig()
		cfg.SetRoot(a.Home)
		if err := doc.SaveAs(cfg.GenesisFile()); err != nil {
			s.T.Fatal(err)
		}
	}
	b, err := genesis.Marshal(g)
	if err != nil {
		s.T.Fatal(err)
	}
	s.GFile = filepath.Join(s.T.TempDir(), "writ-genesis.json")
	if err := os.WriteFile(s.GFile, b, 0o644); err != nil {
		s.T.Fatal(err)
	}
}

func (s *NetStand) Genesis(first int) genesis.Genesis {
	s.T.Helper()
	g := genesis.Genesis{ChainID: NetChain, Time: uint64(time.Now().Unix()), Params: params.Default(), Threshold: 1,
		RootKeys: []genesis.Key{genesis.KeyOf(rootPub(&s.Root))}, Anchors: []genesis.Anchor{s.Anchors[first].Anchor}}
	s.writeGenesis(&g)
	return g
}

func (s *NetStand) addressedGenesis(set ...int) genesis.Genesis {
	s.T.Helper()
	return s.AddressedGenesis(nil, set...)
}

func (s *NetStand) AddressedGenesis(edit func(*genesis.Genesis), set ...int) genesis.Genesis {
	s.T.Helper()
	g := genesis.Genesis{ChainID: NetChain, Time: uint64(time.Now().Unix()), AppVersion: 1, Params: params.Default(), Threshold: 1,
		RootKeys: []genesis.Key{genesis.KeyOf(rootPub(&s.Root))}}
	for _, i := range set {
		a := s.Anchors[i].Anchor
		ep := s.Endpoint(i)
		a.Endpoint = ep.String()
		g.Anchors = append(g.Anchors, a)
	}
	if edit != nil {
		edit(&g)
	}
	s.writeGenesis(&g)
	return g
}

func (s *NetStand) Tune(a *NetAnchor, edit func(*anchor.NodeConfig)) {
	s.T.Helper()
	nc, err := anchor.LoadNodeConfig(a.Home)
	if err != nil {
		nc = anchor.DefaultNodeConfig(a.Home)
	}
	nc.RPC = "tcp://" + a.At(a.RPC)
	nc.CommitTimeoutMS, nc.App.RenewalSeconds, nc.RedialSeconds = 300, 1, 2
	if edit != nil {
		edit(&nc)
	}
	if err := anchor.SaveNodeConfig(a.Home, &nc); err != nil {
		s.T.Fatal(err)
	}
}

func (s *NetStand) Start(a *NetAnchor) {
	s.T.Helper()
	bin := s.Bin
	if a.Bin != "" {
		bin = a.Bin
	}
	cmd := exec.Command("ip", "netns", "exec", a.NS, bin, "run", a.Home)
	cmd.Env = append(os.Environ(), "GOMAXPROCS=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	proctest.Child(cmd)
	logf, err := os.OpenFile(filepath.Join(a.Home, "anchor.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		s.T.Fatal(err)
	}
	cmd.Stdout, cmd.Stderr = logf, logf
	err = cmd.Start()
	logf.Close()
	if err != nil {
		s.T.Fatal(err)
	}
	a.Proc = cmd
}

func (s *NetStand) Kill(a *NetAnchor) {
	if a.Proc != nil {
		syscall.Kill(-a.Proc.Process.Pid, syscall.SIGKILL)
		a.Proc.Wait()
		a.Proc = nil
	}
}

func (s *NetStand) Call(a *NetAnchor, method string, out any) error {
	c := &http.Client{Timeout: 15 * time.Second}
	res, err := c.Get("http://" + a.At(a.RPC) + "/" + method)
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

func (s *NetStand) Height(a *NetAnchor) int64 {
	var st struct {
		SyncInfo struct {
			Height int64 `json:"latest_block_height,string"`
		} `json:"sync_info"`
	}
	if s.Call(a, "status", &st) != nil {
		return 0
	}
	return st.SyncInfo.Height
}

func (s *NetStand) WaitHeight(a *NetAnchor, h int64, within time.Duration) {
	s.T.Helper()
	deadline := time.Now().Add(within)
	for s.Height(a) < h {
		if time.Now().After(deadline) {
			s.T.Fatalf("%s at height %d, want %d", a.Home, s.Height(a), h)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func (s *NetStand) BlockHash(a *NetAnchor, h int64) string {
	s.T.Helper()
	var b struct {
		ID struct {
			Hash string `json:"hash"`
		} `json:"block_id"`
	}
	if err := s.Call(a, fmt.Sprintf("block?height=%d", h), &b); err != nil {
		s.T.Fatal(err)
	}
	return strings.ToLower(b.ID.Hash)
}

func (s *NetStand) Upgrade(a *NetAnchor) {
	s.T.Helper()
	now := uint64(time.Now().Unix())
	T := now + 12
	o := op.Op{ChainID: []byte(NetChain), Counter: 1, NotAfter: now + params.Day, Kind: op.KindUpgrade}
	o.Body.Upgrade = op.Upgrade{Version: 1, At: T}
	lim := params.Default().Limits
	d, err := draft.New(&o, op.KeyID{}, &lim)
	if err != nil {
		s.T.Fatal(err)
	}
	if err := d.SignRoot(&s.Root, 0, 1, rand.Reader); err != nil {
		s.T.Fatal(err)
	}
	tx, err := d.AppendEnvelope(nil, 1)
	if err != nil {
		s.T.Fatal(err)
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
	if err := s.Call(a, "broadcast_tx_commit?tx=0x"+hex.EncodeToString(tx), &res); err != nil || res.CheckTx.Code != 0 || res.TxResult.Code != 0 {
		s.T.Fatalf("Upgrade: %v %+v", err, res)
	}
	for time.Now().Unix() <= int64(T)+1 {
		time.Sleep(200 * time.Millisecond)
	}
	s.WaitHeight(a, s.Height(a)+2, 30*time.Second)
}

func (s *NetStand) InitCLI() {
	s.T.Helper()
	if s.Writ == "" {
		s.Writ = binary(s.T, "WRIT_BIN", "github.com/crn4/writ/cmd/writ")
	}
	s.CLI = s.T.TempDir()
	s.Pass = filepath.Join(s.CLI, "pass")
	if err := os.WriteFile(s.Pass, []byte("pw\n"), 0o600); err != nil {
		s.T.Fatal(err)
	}
	b, err := keyfile.Seal(&s.Root, []byte("pw"), keyfile.KDF{Time: 1, MemoryKiB: 8 << 10, Threads: 1}, rand.Reader)
	if err != nil {
		s.T.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(s.CLI, "keys"), 0o700); err != nil {
		s.T.Fatal(err)
	}
	if err := keyfile.Write(filepath.Join(s.CLI, "keys", "owner.key"), b); err != nil {
		s.T.Fatal(err)
	}
}

func (s *NetStand) Run(args ...string) (string, error) {
	cmd := exec.Command(s.Writ, args...)
	cmd.Env = append(os.Environ(), "WRIT_HOME="+s.CLI, "WRIT_PASSPHRASE_FILE="+s.Pass)
	out, err := cmd.CombinedOutput()
	s.T.Logf("writ %s:\n%s", strings.Join(args[:min(2, len(args))], " "), out)
	return string(out), err
}

func (s *NetStand) Must(args ...string) string {
	s.T.Helper()
	out, err := s.Run(args...)
	if err != nil {
		s.T.Fatalf("writ %q: %v", args, err)
	}
	return out
}

func (s *NetStand) Join(a *NetAnchor, peers ...*NetAnchor) string {
	s.T.Helper()
	spec := s.InitJoin(a, peers...)
	s.Serve(a)
	return spec
}

func (s *NetStand) InitJoin(a *NetAnchor, peers ...*NetAnchor) string {
	s.T.Helper()
	h := s.Height(peers[0])
	if h < 2 {
		s.WaitHeight(peers[0], 2, 30*time.Second)
		h = s.Height(peers[0])
	}
	trust := fmt.Sprintf("%d:%s", h, s.BlockHash(peers[0], h))
	cfg := cmtcfg.DefaultConfig()
	cfg.SetRoot(a.Home)
	os.Remove(cfg.GenesisFile())
	var ps, pulse []string
	for _, p := range peers {
		ps, pulse = append(ps, p.ID+"@"+p.At(p.P2P)), append(pulse, p.URL())
	}
	out, err := exec.Command(s.Bin, "init", a.Home, "-join", "-trust", trust, "-endpoint", a.At(a.SV), "-genesis", s.GFile,
		"-peers", strings.Join(ps, ","), "-pulse-peers", strings.Join(pulse, ","),
		"-p2p", "tcp://"+a.At(a.P2P), "-rpc", fmt.Sprintf("tcp://127.0.0.1:%d", a.RPC),
		"-service", "tcp://"+a.At(a.SV), "-reflect", "udp://"+a.At(a.SV)).CombinedOutput()
	if err != nil {
		s.T.Fatalf("init -join: %v\n%s", err, out)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	at := slices.IndexFunc(lines, func(l string) bool { return strings.HasPrefix(l, "writ anchor add ") })
	if at < 0 {
		s.T.Fatalf("init -join printed %q", out)
	}
	spec := strings.TrimPrefix(lines[at], "writ anchor add ")
	if !strings.Contains(string(out), "started from a snapshot at height") {
		s.T.Fatalf("init -join did not start from a snapshot:\n%s", out)
	}
	if strings.Contains(string(out), "warning:") {
		s.T.Fatalf("init -join warned with every other anchor answering:\n%s", out)
	}
	s.T.Logf("%s: %s", a.Home, strings.Join(lines, " | "))
	return spec
}

func (s *NetStand) Serve(a *NetAnchor) {
	s.T.Helper()
	s.Tune(a, nil)
	s.listening(a)
}

func (s *NetStand) ServeQuiet(a *NetAnchor) {
	s.T.Helper()
	s.quiet(a)
	s.listening(a)
}

func (s *NetStand) listening(a *NetAnchor) {
	s.T.Helper()
	s.Start(a)
	deadline := time.Now().Add(30 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp", a.At(a.SV), time.Second)
		if err == nil {
			conn.Close()
			return
		}
		if time.Now().After(deadline) {
			s.T.Fatalf("%s serves nothing: %v", a.Home, err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func (s *NetStand) Endpoint(i int) op.Endpoint {
	a := s.Anchors[i]
	ep := op.Endpoint{Addr: op.AddressOf(a.IP), Port: uint16(a.SV), P2PPort: uint16(a.P2P)}
	if _, err := hex.Decode(ep.NodeID[:], []byte(a.ID)); err != nil {
		s.T.Fatal(err)
	}
	return ep
}

func (s *NetStand) quiet(a *NetAnchor) {
	s.Tune(a, func(nc *anchor.NodeConfig) {
		nc.P2P, nc.Service, nc.Reflect = "tcp://"+a.At(a.P2P), "tcp://"+a.At(a.SV), "udp://"+a.At(a.SV)
		nc.PublicEndpoint = a.At(a.SV)
		nc.CommitTimeoutMS, nc.App.RenewalSeconds, nc.PulseSeconds = 1000, replaceRenewal, int64(ReplacePulse/time.Second)
	})
}

func (s *NetStand) Sign(o *op.Op, cosigners ...*sig.PrivateKey) []byte {
	s.T.Helper()
	s.counter++
	o.ChainID, o.Counter, o.NotAfter = []byte(NetChain), s.counter, uint64(time.Now().Unix())+3600
	lim := params.Default().Limits
	d, err := draft.New(o, op.KeyID{}, &lim)
	if err != nil {
		s.T.Fatal(err)
	}
	if err := d.SignRoot(&s.Root, 0, 1, rand.Reader); err != nil {
		s.T.Fatal(err)
	}
	for _, k := range cosigners {
		if _, err := d.Sign(k, rand.Reader); err != nil {
			s.T.Fatal(err)
		}
	}
	tx, err := d.AppendEnvelope(nil, 1)
	if err != nil {
		s.T.Fatal(err)
	}
	return tx
}

func (s *NetStand) Grant() []byte {
	s.T.Helper()
	subject, err := sig.GenerateKey(sig.Ed25519, rand.Reader)
	if err != nil {
		s.T.Fatal(err)
	}
	p, _ := op.NewPath("t1")
	area, _ := op.NewArea(op.AreaItem{Path: p, Subtree: true})
	caps, _ := op.NewCaps(op.Cap{Action: op.ActEnroll, Area: area})
	o := op.Op{Kind: op.KindGrant}
	o.Body.Grant = op.Grant{Subject: rootPub(&subject), Label: []byte("admin"), Caps: caps, NodeLimit: 2, DeviceLimit: 2,
		FactLimit: 20, Term: uint64(time.Now().Unix()) + 30*params.Day}
	return s.Sign(&o, &subject)
}

func (s *NetStand) replacement(remove, add []int) []byte {
	s.T.Helper()
	var rv []op.ValidatorKey
	for _, i := range remove {
		raw, err := hex.DecodeString(s.Anchors[i].Anchor.Validator)
		if err != nil {
			s.T.Fatal(err)
		}
		rv = append(rv, op.ValidatorKey(raw))
	}
	var ad []op.Anchor
	for _, i := range add {
		raw, err := hex.DecodeString(s.Anchors[i].Anchor.Validator)
		if err != nil {
			s.T.Fatal(err)
		}
		fk, err := s.Anchors[i].Anchor.Freshness.PubKey()
		if err != nil {
			s.T.Fatal(err)
		}
		ad = append(ad, op.Anchor{Validator: op.ValidatorKey(raw), Freshness: fk, HasEndpoint: true, Endpoint: s.Endpoint(i)})
	}
	rm, err := op.NewValidators(rv...)
	if err != nil {
		s.T.Fatal(err)
	}
	as, err := op.NewAnchors(ad...)
	if err != nil {
		s.T.Fatal(err)
	}
	var keys []*sig.PrivateKey
	for _, i := range add {
		k, err := anchor.LoadFreshness(filepath.Join(s.Anchors[i].Home, anchor.FreshnessFile))
		if err != nil {
			s.T.Fatal(err)
		}
		keys = append(keys, &k)
	}
	o := op.Op{Kind: op.KindAnchorSet}
	o.Body.AnchorSet = op.AnchorSet{Remove: rm, Add: as}
	return s.Sign(&o, keys...)
}

func (s *NetStand) Submit(to int, tx []byte) int64 {
	s.T.Helper()
	var res struct {
		CheckTx struct {
			Code int    `json:"code"`
			Log  string `json:"log"`
		} `json:"check_tx"`
		TxResult struct {
			Code int    `json:"code"`
			Log  string `json:"log"`
		} `json:"tx_result"`
		Height int64 `json:"height,string"`
	}
	if err := s.Call(s.Anchors[to], "broadcast_tx_commit?tx=0x"+hex.EncodeToString(tx), &res); err != nil || res.CheckTx.Code != 0 || res.TxResult.Code != 0 {
		s.T.Fatalf("submit to %s: %v %+v", s.Names[to], err, res)
	}
	return res.Height
}

func (s *NetStand) Post(i int, path string, body []byte) (int, []byte, error) {
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: s.TLS, DisableKeepAlives: true}}
	res, err := c.Post(s.Anchors[i].URL()+path, "application/cbor", bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	return res.StatusCode, b, err
}

func (s *NetStand) introduce(tx []byte, to ...int) {
	s.T.Helper()
	for _, i := range to {
		code, b, err := s.Post(i, "/introduce", tx)
		if err != nil || code != http.StatusOK {
			s.T.Fatalf("introduce to %s: %d %v %s", s.Names[i], code, err, b)
		}
	}
}

func (s *NetStand) Signers(set []int) []fresh.Signer {
	out := make([]fresh.Signer, 0, len(set))
	for _, i := range set {
		out = append(out, fresh.Signer{Anchor: s.Keys[i], Power: 1})
	}
	return out
}

func (s *NetStand) Who(id op.KeyID) int {
	return slices.IndexFunc(s.Keys, func(k fresh.Anchor) bool { return k.ID == id })
}

func (s *NetStand) SigsOf(p *fresh.Pulse) []int {
	var out []int
	for _, sg := range p.Sigs {
		out = append(out, s.Who(sg.Anchor))
	}
	return out
}

func (s *NetStand) Ask(i int, peer bool) (int, *fresh.Answer, error) {
	var nonce fresh.Nonce
	rand.Read(nonce[:])
	req := fresh.AppendPulseRequest(nil, &nonce)
	if peer {
		req = fresh.AppendPeerRequest(nil, &nonce)
	}
	code, b, err := s.Post(i, "/fresh", req)
	if err != nil || code != http.StatusOK {
		return code, nil, err
	}
	a, err := fresh.DecodeAnswer(b)
	if err != nil {
		return code, nil, err
	}
	return code, &a, nil
}

func (s *NetStand) Ready(i int, head *NetAnchor, within time.Duration) {
	s.T.Helper()
	deadline := time.Now().Add(within)
	for {
		h := s.Height(head)
		_, c, err := s.Ask(i, true)
		if err == nil && c != nil && s.Height(s.Anchors[i]) >= h && c.Pulse.Height >= uint64(h) && slices.Contains(s.SigsOf(&c.Pulse), i) {
			if code, _, _ := s.Ask(i, false); code == http.StatusOK {
				return
			}
		}
		if time.Now().After(deadline) {
			s.T.Fatalf("newcomer %s not ready within %v: height %d, head %d", s.Names[i], within, s.Height(s.Anchors[i]), h)
		}
		time.Sleep(300 * time.Millisecond)
	}
}

func (s *NetStand) exited(i int, within time.Duration) {
	s.T.Helper()
	a := s.Anchors[i]
	done := make(chan error, 1)
	go func() { done <- a.Proc.Wait() }()
	select {
	case err := <-done:
		a.Proc = nil
		if err != nil {
			s.T.Fatalf("%s exited with %v", s.Names[i], err)
		}
	case <-time.After(within):
		s.T.Fatalf("%s still runs %v after its removal", s.Names[i], within)
	}
}

func (s *NetStand) freshAll(within time.Duration, is ...int) {
	s.T.Helper()
	deadline := time.Now().Add(within)
	for _, i := range is {
		for code, _, _ := s.Ask(i, false); code != http.StatusOK; code, _, _ = s.Ask(i, false) {
			if time.Now().After(deadline) {
				s.T.Fatalf("%s answers /fresh %d after %v", s.Names[i], code, within)
			}
			time.Sleep(300 * time.Millisecond)
		}
	}
}

func (s *NetStand) Label(is []int) string {
	var b strings.Builder
	for _, i := range is {
		if i < 0 {
			b.WriteByte('?')
			continue
		}
		b.WriteString(s.Names[i])
	}
	return b.String()
}

func (s *NetStand) ValidatorsAt(from int, h uint64) []int {
	s.T.Helper()
	var res struct {
		Validators []struct {
			PubKey struct {
				Value []byte `json:"value"`
			} `json:"pub_key"`
		} `json:"validators"`
	}
	if err := s.Call(s.Anchors[from], fmt.Sprintf("validators?height=%d&per_page=100", h), &res); err != nil {
		s.T.Fatalf("validators at %d: %v", h, err)
	}
	var out []int
	for _, v := range res.Validators {
		out = append(out, slices.IndexFunc(s.Anchors, func(a *NetAnchor) bool { return a.Anchor.Validator == hex.EncodeToString(v.PubKey.Value) }))
	}
	slices.Sort(out)
	return out
}

func (s *NetStand) BeginAddressed(set []int) genesis.Genesis {
	s.T.Helper()
	g := s.addressedGenesis(set...)
	for _, i := range set {
		s.quiet(s.Anchors[i])
		s.Start(s.Anchors[i])
	}
	s.WaitHeight(s.Anchors[set[0]], 1, 60*time.Second)
	s.freshAll(60*time.Second, set...)
	s.Submit(set[0], s.Grant())
	return g
}

type ReplaceStep struct {
	Remove, Add []int
	CLI         bool
}

type Change struct {
	Block    uint64
	Sent     time.Duration
	Next     []int
	Survivor int
}

func (s *NetStand) Replace(st ReplaceStep, current []int, specs map[int]string, watch func(...int), since time.Time) Change {
	s.T.Helper()
	survivor := current[slices.IndexFunc(current, func(i int) bool { return !slices.Contains(st.Remove, i) })]
	head := s.Anchors[survivor]
	next := slices.DeleteFunc(slices.Clone(current), func(i int) bool { return slices.Contains(st.Remove, i) })
	next = append(next, st.Add...)
	slices.Sort(next)
	c := Change{Sent: time.Since(since), Next: next, Survivor: survivor}
	switch {
	case st.CLI && len(st.Add) == 1 && len(st.Remove) == 0:
		watch(st.Add...)
		c.Block = blockOf(s.T, s.Must("anchor", "add", specs[st.Add[0]], "-key", "owner", "-wait", "2m"))
	case st.CLI && len(st.Remove) == 1 && len(st.Add) == 0:
		c.Block = blockOf(s.T, s.Must("anchor", "remove", s.Anchors[st.Remove[0]].Anchor.Validator, "-key", "owner"))
	case st.CLI:
		s.T.Fatalf("the CLI makes one change at a time: %+v", st)
	default:
		tx := s.replacement(st.Remove, st.Add)
		s.introduce(tx, current...)
		for _, i := range st.Add {
			s.Ready(i, head, 120*time.Second)
		}
		watch(st.Add...)
		time.Sleep(2 * ReplacePulse)
		c.Sent = time.Since(since)
		c.Block = uint64(s.Submit(survivor, tx))
	}
	return c
}

func (s *NetStand) Settle(st ReplaceStep, c Change) {
	s.T.Helper()
	for _, i := range st.Remove {
		s.exited(i, 60*time.Second)
		s.T.Logf("%s exited", s.Names[i])
	}
	s.WaitHeight(s.Anchors[c.Survivor], int64(c.Block)+2, 60*time.Second)
	if got := s.ValidatorsAt(c.Survivor, c.Block+2); !slices.Equal(got, c.Next) {
		s.T.Fatalf("the validators after block %d are [%s], want [%s]", c.Block, s.Label(got), s.Label(c.Next))
	}
}

var inBlock = regexp.MustCompile(`in block (\d+)`)

func blockOf(t *testing.T, out string) uint64 {
	t.Helper()
	m := inBlock.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no block in %q", out)
	}
	h, err := strconv.ParseUint(m[1], 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

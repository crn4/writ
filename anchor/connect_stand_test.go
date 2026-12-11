//go:build stand && linux

package anchor

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	cmtcfg "github.com/cometbft/cometbft/config"
	rpchttp "github.com/cometbft/cometbft/rpc/client/http"

	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/internal/proctest"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
)

const (
	standNet    = "10.213.0."
	standRedial = 2
)

type standNode struct {
	ns     string
	ip     netip.Addr
	ports  [3]int
	home   string
	id     string
	anchor genesis.Anchor
	public string
	proc   *exec.Cmd
}

type standCluster struct {
	t     *testing.T
	bin   string
	tag   string
	w     *testNet
	nodes []*standNode
	set   []fresh.Anchor
	renew uint64
}

func standRun(t *testing.T, name string, args ...string) {
	t.Helper()
	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		t.Fatalf("%s %q: %v\n%s", name, args, err, out)
	}
}

func newStand(t *testing.T, nets, homes int) *standCluster {
	if os.Geteuid() != 0 {
		t.Skip("needs root for network namespaces")
	}
	if testing.Short() {
		t.Skip("runs CometBFT nodes")
	}
	c := &standCluster{t: t, bin: anchorBin, tag: fmt.Sprintf("%05d", os.Getpid()%100000)}
	bridge := "wtb" + c.tag
	standRun(t, "ip", "link", "add", bridge, "type", "bridge")
	t.Cleanup(func() { exec.Command("ip", "link", "del", bridge).Run() })
	standRun(t, "ip", "addr", "add", standNet+"254/24", "dev", bridge)
	standRun(t, "ip", "link", "set", bridge, "up")
	for i := range nets {
		ns, veth, peer := fmt.Sprintf("wtn%s-%d", c.tag, i), fmt.Sprintf("wtv%s%d", c.tag, i), fmt.Sprintf("wtp%s%d", c.tag, i)
		standRun(t, "ip", "netns", "add", ns)
		t.Cleanup(func() {
			exec.Command("ip", "link", "del", veth).Run()
			exec.Command("ip", "netns", "del", ns).Run()
		})
		standRun(t, "ip", "link", "add", veth, "type", "veth", "peer", "name", peer, "netns", ns)
		standRun(t, "ip", "link", "set", veth, "master", bridge, "up")
		standRun(t, "ip", "-n", ns, "addr", "add", fmt.Sprintf("%s%d/24", standNet, i+1), "dev", peer)
		standRun(t, "ip", "-n", ns, "link", "set", peer, "up")
		standRun(t, "ip", "-n", ns, "link", "set", "lo", "up")
	}
	tn := Testnet{Dir: t.TempDir(), Anchors: homes}
	anchors, err := tn.Keys()
	if err != nil {
		t.Fatal(err)
	}
	for i := range homes {
		c.nodes = append(c.nodes, &standNode{home: tn.Home(i), id: string(tn.NodeIDs()[i]), anchor: anchors[i]})
	}
	c.w = &testNet{t: t, root: key(t, "root"), time: uint64(time.Now().Unix())}
	t.Cleanup(func() {
		for i := range c.nodes {
			c.kill(i)
		}
		if t.Failed() {
			for _, n := range c.nodes {
				if b, err := os.ReadFile(filepath.Join(n.home, "anchor.log")); err == nil {
					t.Logf("%s log tail:\n%s", n.home, tail(string(b), 30))
				}
			}
		}
	})
	return c
}

func (c *standCluster) place(i, net int, base int) {
	n := c.nodes[i]
	n.ns, n.ip = fmt.Sprintf("wtn%s-%d", c.tag, net), netip.MustParseAddr(fmt.Sprintf("%s%d", standNet, net+1))
	n.ports = [3]int{base, base + 1, base + 4}
}

func (n *standNode) at(port int) string { return netip.AddrPortFrom(n.ip, uint16(port)).String() }

func (n *standNode) peer() string { return n.id + "@" + n.at(n.ports[0]) }

func (n *standNode) url() string { return "https://" + n.at(n.ports[2]) }

func (c *standCluster) genesis(set ...int) genesis.Genesis {
	return c.genesisAt(0, set...)
}

func (c *standCluster) endpoint(i int) op.Endpoint {
	n := c.nodes[i]
	ep := op.Endpoint{Addr: op.AddressOf(n.ip), Port: uint16(n.ports[2]), P2PPort: uint16(n.ports[0])}
	if _, err := hex.Decode(ep.NodeID[:], []byte(n.id)); err != nil {
		c.t.Fatal(err)
	}
	return ep
}

func (c *standCluster) genesisAt(version uint64, set ...int) genesis.Genesis {
	g := genesis.Genesis{ChainID: chainID, Time: c.w.time, AppVersion: version, Params: params.Default(), Threshold: 1, RootKeys: []genesis.Key{genesis.KeyOf(pub(&c.w.root))}}
	for _, i := range set {
		a := c.nodes[i].anchor
		if version >= 1 {
			ep := c.endpoint(i)
			a.Endpoint = ep.String()
			c.nodes[i].public = netip.AddrPortFrom(c.nodes[i].ip, ep.Port).String()
		}
		g.Anchors = append(g.Anchors, a)
		pk, err := c.nodes[i].anchor.Freshness.PubKey()
		if err != nil {
			c.t.Fatal(err)
		}
		p, err := sig.ParsePublicKey(pk.Alg, pk.Bytes)
		if err != nil {
			c.t.Fatal(err)
		}
		c.set = append(c.set, fresh.Anchor{ID: pk.ID(), Key: p})
	}
	doc, err := CometGenesis(&g)
	if err != nil {
		c.t.Fatal(err)
	}
	for _, n := range c.nodes {
		cfg := cmtcfg.DefaultConfig()
		cfg.SetRoot(n.home)
		if err := doc.SaveAs(cfg.GenesisFile()); err != nil {
			c.t.Fatal(err)
		}
	}
	return g
}

func (c *standCluster) configure(i int, peers, pulse []int) {
	n := c.nodes[i]
	nc := DefaultNodeConfig(n.home)
	nc.P2P, nc.RPC = "tcp://"+n.at(n.ports[0]), "tcp://"+n.at(n.ports[1])
	nc.Service, nc.Reflect = "tcp://"+n.at(n.ports[2]), "udp://"+n.at(n.ports[2])
	nc.CommitTimeoutMS, nc.App.RenewalSeconds, nc.RedialSeconds = 300, max(c.renew, 1), standRedial
	nc.PublicEndpoint = n.public
	nc.RPCMethods = append(nc.RPCMethods, "abci_query")
	nc.App.SnapshotOps, nc.App.SnapshotSeconds, nc.App.SnapshotMinSeconds = 1, 1, 0
	for _, j := range peers {
		nc.Peers = append(nc.Peers, c.nodes[j].peer())
	}
	for _, j := range pulse {
		nc.PulsePeers = append(nc.PulsePeers, c.nodes[j].url())
	}
	if err := SaveNodeConfig(n.home, &nc); err != nil {
		c.t.Fatal(err)
	}
}

func (c *standCluster) start(is ...int) {
	for _, i := range is {
		n := c.nodes[i]
		cmd := exec.Command("ip", "netns", "exec", n.ns, c.bin, "run", n.home)
		cmd.Env = append(os.Environ(), "GOMAXPROCS=1")
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		proctest.Child(cmd)
		logf, err := os.OpenFile(filepath.Join(n.home, "anchor.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			c.t.Fatal(err)
		}
		cmd.Stdout, cmd.Stderr = logf, logf
		err = cmd.Start()
		logf.Close()
		if err != nil {
			c.t.Fatal(err)
		}
		n.proc = cmd
	}
}

func (c *standCluster) kill(i int) {
	if p := c.nodes[i].proc; p != nil {
		syscall.Kill(-p.Process.Pid, syscall.SIGKILL)
		p.Wait()
		c.nodes[i].proc = nil
	}
}

func (c *standCluster) client(i int) *rpchttp.HTTP {
	cl, err := rpchttp.NewWithTimeout("tcp://"+c.nodes[i].at(c.nodes[i].ports[1]), "/websocket", 3)
	if err != nil {
		c.t.Fatal(err)
	}
	return cl
}

func (c *standCluster) height(i int) int64 {
	st, err := c.client(i).Status(context.Background())
	if err != nil {
		return 0
	}
	return st.SyncInfo.LatestBlockHeight
}

func (c *standCluster) waitHeight(i int, h int64, within time.Duration) {
	c.t.Helper()
	deadline := time.Now().Add(within)
	for c.height(i) < h {
		if time.Now().After(deadline) {
			c.t.Fatalf("node %d at height %d, want %d", i, c.height(i), h)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func (c *standCluster) netInfo(i int) ([]string, error) {
	ni, err := c.client(i).NetInfo(context.Background())
	if err != nil {
		return nil, err
	}
	var out []string
	for _, p := range ni.Peers {
		out = append(out, string(p.NodeInfo.DefaultNodeID))
	}
	return out, nil
}

func (c *standCluster) peers(i int) []string {
	out, _ := c.netInfo(i)
	return out
}

func (c *standCluster) peersNow(i int) []string {
	c.t.Helper()
	out, err := c.netInfo(i)
	if err != nil {
		c.t.Fatalf("node %d does not answer: %v", i, err)
	}
	return out
}

func (c *standCluster) waitAnswers(within time.Duration, is ...int) {
	c.t.Helper()
	deadline := time.Now().Add(within)
	for _, i := range is {
		for _, err := c.netInfo(i); err != nil; _, err = c.netInfo(i) {
			if time.Now().After(deadline) {
				c.t.Fatalf("node %d does not answer after %v: %v", i, within, err)
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
}

func (c *standCluster) waitLinked(i, j int, within time.Duration) {
	c.t.Helper()
	deadline := time.Now().Add(within)
	for !slices.Contains(c.peers(i), c.nodes[j].id) || !slices.Contains(c.peers(j), c.nodes[i].id) {
		if time.Now().After(deadline) {
			c.t.Fatalf("nodes %d and %d not connected after %v: %q, %q", i, j, within, c.peers(i), c.peers(j))
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func (c *standCluster) submit(i int, tx []byte) int64 {
	c.t.Helper()
	res, err := c.client(i).BroadcastTxCommit(context.Background(), tx)
	if err != nil || res.CheckTx.Code != 0 || res.TxResult.Code != 0 {
		c.t.Fatalf("submit to %d: %v %+v", i, err, res)
	}
	return res.Height
}

func (c *standCluster) upgrade(at int) {
	c.t.Helper()
	c.w.time = uint64(time.Now().Unix())
	T := c.w.time + 12
	c.submit(at, c.w.upgrade(1, T, 1))
	for time.Now().Unix() <= int64(T)+1 {
		time.Sleep(200 * time.Millisecond)
	}
	c.waitHeight(at, c.height(at)+2, 30*time.Second)
}

func (c *standCluster) addition(i int, counter uint64) []byte {
	c.t.Helper()
	n := c.nodes[i]
	raw, err := hex.DecodeString(n.anchor.Validator)
	if err != nil {
		c.t.Fatal(err)
	}
	fk, err := n.anchor.Freshness.PubKey()
	if err != nil {
		c.t.Fatal(err)
	}
	priv, err := LoadFreshness(filepath.Join(n.home, FreshnessFile))
	if err != nil {
		c.t.Fatal(err)
	}
	ep := c.endpoint(i)
	c.w.time = uint64(time.Now().Unix())
	return c.w.anchorSet(nil, []op.Anchor{{Validator: op.ValidatorKey(raw), Freshness: fk, HasEndpoint: true, Endpoint: ep}}, counter, &priv)
}

func (c *standCluster) introduce(to int, tx []byte) {
	c.t.Helper()
	cl := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: anchortls.Client([]byte(chainID), func() ([]fresh.Anchor, error) { return c.set, nil }, time.Now)}}
	res, err := cl.Post(c.nodes[to].url()+"/introduce", "application/cbor", bytes.NewReader(tx))
	if err != nil {
		c.t.Fatalf("introduce to %d: %v", to, err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		c.t.Fatalf("introduce to %d: %s", to, res.Status)
	}
}

func (c *standCluster) noPeers(i int, others ...int) {
	c.t.Helper()
	got := c.peersNow(i)
	for _, j := range others {
		if slices.Contains(got, c.nodes[j].id) {
			c.t.Fatalf("node %d connected to %d: %q", i, j, got)
		}
	}
}

const tick = standRedial * time.Second

func TestAnchorsConnectFromTheState(t *testing.T) {
	const a, b, cc, d, e, e2 = 0, 1, 2, 3, 4, 5
	c := newStand(t, 5, 6)
	for i := range 5 {
		c.place(i, i, 26656)
	}
	c.place(e2, a, 27656)
	c.genesis(a, b)
	c.configure(a, []int{b}, []int{b})
	c.configure(b, []int{a}, []int{a})
	c.configure(cc, []int{a, b}, []int{a, b})
	c.configure(d, []int{a, b}, []int{a, b})
	c.configure(e, []int{cc}, nil)
	c.configure(e2, []int{cc}, nil)
	c.start(a, b)
	c.waitHeight(a, 2, 60*time.Second)
	c.upgrade(a)
	c.start(cc, d)
	time.Sleep(3 * tick)
	if h := c.height(cc); h > 0 {
		t.Fatalf("a node not yet introduced synced to %d", h)
	}
	addC := c.addition(cc, 2)
	c.introduce(a, addC)
	c.introduce(b, addC)
	c.waitHeight(cc, c.height(a), 60*time.Second)
	hc := c.submit(a, addC)
	c.waitHeight(cc, hc+2, 30*time.Second)
	addD := c.addition(d, 3)
	c.introduce(a, addD)
	c.introduce(b, addD)
	c.waitHeight(d, c.height(a), 60*time.Second)
	if slices.Contains(c.peersNow(d), c.nodes[cc].id) {
		t.Fatal("c and d connected before d was in the state")
	}
	hd := c.submit(a, addD)
	began := time.Now()
	c.waitHeight(d, hd+1, 30*time.Second)
	c.waitLinked(cc, d, 3*tick+tick/3+2*time.Second)
	t.Logf("c and d connected %v after the operation adding d was committed", time.Since(began))
	c.kill(a)
	c.start(e, e2)
	c.waitAnswers(30*time.Second, e, e2)
	time.Sleep(4 * tick)
	alone := 0
	for range 10 {
		c.noPeers(cc, e, e2)
		if p := c.peersNow(e); len(p) != 0 {
			t.Fatalf("the stranger e has peers %q", p)
		}
		if len(c.peersNow(e2)) == 0 {
			alone++
		}
		time.Sleep(tick / 10)
	}
	if alone == 0 {
		t.Fatal("the stranger e2 at an admitted address kept a peer through the whole window")
	}
	logc, err := os.ReadFile(filepath.Join(c.nodes[cc].home, "anchor.log"))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []struct {
		name string
		text string
		want bool
	}{
		{"e2 past the address filter and refused by its ID", "filtered ID<" + c.nodes[e2].id + ">", true},
		{"e refused by its address", "filtered CONN<" + c.nodes[e].ip.String() + ":", true},
		{"e at the ID filter", "filtered ID<" + c.nodes[e].id + ">", false},
	} {
		if strings.Contains(string(logc), s.text) != s.want {
			t.Fatalf("c's log: %s: %q present %v, want %v", s.name, s.text, !s.want, s.want)
		}
	}
	c.kill(e)
	c.kill(e2)
	top := c.height(b)
	c.waitHeight(b, top+3, 30*time.Second)
	c.waitHeight(cc, top+3, 30*time.Second)
	c.kill(cc)
	c.kill(d)
	c.start(cc, d)
	c.waitLinked(cc, d, 3*tick+tick/3+10*time.Second)
	top = c.height(b)
	c.waitHeight(d, top+3, 60*time.Second)
}

func TestIntroducedAnchorSyncsBeforeItsOperation(t *testing.T) {
	const a, n = 0, 1
	c := newStand(t, 2, 2)
	c.place(a, 0, 26656)
	c.place(n, 1, 26656)
	c.genesis(a)
	c.configure(a, nil, nil)
	c.configure(n, []int{a}, []int{a})
	c.start(a)
	c.waitHeight(a, 2, 60*time.Second)
	c.upgrade(a)
	c.start(n)
	time.Sleep(3 * tick)
	if h := c.height(n); h > 0 {
		t.Fatalf("the newcomer synced to %d before its introduction", h)
	}
	add := c.addition(n, 2)
	c.introduce(a, add)
	c.introduce(a, add)
	c.waitHeight(n, c.height(a), 60*time.Second)
	if !strings.Contains(fmt.Sprint(c.peers(a)), c.nodes[n].id) {
		t.Fatalf("the anchor does not list the newcomer: %q", c.peers(a))
	}
	h := c.submit(a, add)
	c.waitHeight(a, h+5, 30*time.Second)
	c.waitHeight(n, h+5, 30*time.Second)
}

func TestIntroducedAnchorDialedByTheSet(t *testing.T) {
	const a, n = 0, 1
	c := newStand(t, 2, 2)
	c.place(a, 0, 26656)
	c.place(n, 1, 26656)
	c.genesis(a)
	c.configure(a, nil, nil)
	c.configure(n, []int{a}, []int{a})
	for i, peers := range map[int][]string{a: nil, n: {c.nodes[a].id + "@" + c.nodes[a].at(c.nodes[a].ports[0]+7)}} {
		nc, err := LoadNodeConfig(c.nodes[i].home)
		if err != nil {
			t.Fatal(err)
		}
		nc.RedialSeconds, nc.Peers = 3600, peers
		if err := SaveNodeConfig(c.nodes[i].home, &nc); err != nil {
			t.Fatal(err)
		}
	}
	c.start(a)
	c.waitHeight(a, 2, 60*time.Second)
	c.upgrade(a)
	c.start(n)
	time.Sleep(3 * tick)
	c.noPeers(a, n)
	add := c.addition(n, 2)
	c.introduce(a, add)
	c.waitLinked(a, n, 2*time.Second)
	c.waitHeight(n, c.height(a), 60*time.Second)
}

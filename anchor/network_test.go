package anchor

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	stdnet "net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cometbft/cometbft/light"
	rpchttp "github.com/cometbft/cometbft/rpc/client/http"

	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/snapshot"
)

func freeBase(t *testing.T, n int) int {
	t.Helper()
	for base := 30000 + int(time.Now().UnixNano()%20000); base < 60000; base += 3 * n {
		ok := true
		var ls []stdnet.Listener
		for p := base; p < base+3*n && ok; p++ {
			l, err := stdnet.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
			ok = err == nil
			if ok {
				ls = append(ls, l)
			}
		}
		for _, l := range ls {
			l.Close()
		}
		if ok {
			return base
		}
	}
	t.Fatal("no free ports")
	return 0
}

type cluster struct {
	t     *testing.T
	tn    Testnet
	g     genesis.Genesis
	bin   string
	procs []*exec.Cmd
	w     *testNet
}

var anchorBin string

func TestMain(m *testing.M) {
	flag.Parse()
	if anchorBin = os.Getenv("WRIT_ANCHOR_BIN"); anchorBin == "" && !testing.Short() {
		dir, err := os.MkdirTemp("", "writ-anchor-bin")
		if err != nil {
			panic(err)
		}
		anchorBin = filepath.Join(dir, "writ-anchor")
		build := exec.Command("go", "build", "-o", anchorBin, "./cmd/writ-anchor")
		build.Stdout, build.Stderr = os.Stderr, os.Stderr
		if err := build.Run(); err != nil {
			panic(err)
		}
		code := m.Run()
		os.RemoveAll(dir)
		os.Exit(code)
	}
	os.Exit(m.Run())
}

func newCluster(t *testing.T, n, followers int, snapshots int64) *cluster {
	root := key(t, "root")
	return newClusterOf(t, n, followers, snapshots, pub(&root), &root)
}

func newClusterOf(t *testing.T, n, followers int, snapshots int64, rootKey op.PubKey, root *sig.PrivateKey) *cluster {
	return newClusterPaced(t, n, followers, snapshots, rootKey, root, 1)
}

func newClusterPaced(t *testing.T, n, followers int, snapshots int64, rootKey op.PubKey, root *sig.PrivateKey, renew int64) *cluster {
	if testing.Short() {
		t.Skip("runs CometBFT nodes")
	}
	w := &testNet{t: t, time: uint64(time.Now().Unix())}
	if root != nil {
		w.root = *root
	}
	g := genesis.Genesis{ChainID: chainID, Time: w.time, Params: params.Default(), Threshold: 1,
		RootKeys: []genesis.Key{genesis.KeyOf(rootKey)}}
	c := &cluster{t: t, w: w, bin: anchorBin, tn: Testnet{Dir: t.TempDir(), Anchors: n, Host: "127.0.0.1", BasePort: freeBase(t, n+followers),
		CommitMS: 300, Renewal: renew, Snapshots: snapshots, Keep: 20}}
	if err := c.tn.Generate(&g); err != nil {
		t.Fatal(err)
	}
	c.g = g
	c.procs = make([]*exec.Cmd, n+followers)
	for i := range n {
		c.start(i)
	}
	t.Cleanup(func() {
		for i := range c.procs {
			c.kill(i)
		}
	})
	return c
}

func (c *cluster) start(i int) {
	c.t.Helper()
	cmd := exec.Command(c.bin, "run", c.tn.Home(i))
	cmd.Env = append(os.Environ(), "GOMAXPROCS=1")
	logf, err := os.Create(filepath.Join(c.tn.Home(i), "anchor.log"))
	if err != nil {
		c.t.Fatal(err)
	}
	cmd.Stdout, cmd.Stderr = logf, logf
	if err := cmd.Start(); err != nil {
		c.t.Fatal(err)
	}
	c.procs[i] = cmd
}

func (c *cluster) kill(i int) {
	if p := c.procs[i]; p != nil {
		p.Process.Kill()
		p.Wait()
		c.procs[i] = nil
	}
}

func (c *cluster) client(i int) *rpchttp.HTTP {
	c.t.Helper()
	cl, err := rpchttp.New(c.tn.RPC(i), "/websocket")
	if err != nil {
		c.t.Fatal(err)
	}
	return cl
}

func (c *cluster) status(i int) (int64, int64) {
	st, err := c.client(i).Status(context.Background())
	if err != nil {
		return 0, 0
	}
	return st.SyncInfo.LatestBlockHeight, st.SyncInfo.EarliestBlockHeight
}

func (c *cluster) height(i int) int64 {
	h, _ := c.status(i)
	return h
}

func (c *cluster) waitHeight(i int, h int64) {
	c.t.Helper()
	deadline := time.Now().Add(90 * time.Second)
	for c.height(i) < h {
		if time.Now().After(deadline) {
			log, _ := os.ReadFile(filepath.Join(c.tn.Home(i), "anchor.log"))
			var keep []string
			for _, line := range strings.Split(string(log), "\n") {
				if strings.HasPrefix(line, "I[") || strings.HasPrefix(line, "E[") {
					keep = append(keep, line)
				}
			}
			os.WriteFile(filepath.Join(os.TempDir(), fmt.Sprintf("writ-stuck-%d.log", i)), log, 0o600)
			if len(keep) > 40 {
				keep = keep[len(keep)-40:]
			}
			c.t.Fatalf("anchor %d stuck at height %d, want %d:\n%s", i, c.height(i), h, strings.Join(keep, "\n"))
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func (c *cluster) appHash(i int, h int64) string {
	c.t.Helper()
	b, err := c.client(i).Block(context.Background(), &h)
	if err != nil {
		c.t.Fatalf("anchor %d block %d: %v", i, h, err)
	}
	return b.Block.Header.AppHash.String()
}

func (c *cluster) blockHash(i int, h int64) string {
	c.t.Helper()
	b, err := c.client(i).Block(context.Background(), &h)
	if err != nil {
		c.t.Fatalf("anchor %d block %d: %v", i, h, err)
	}
	return b.BlockID.Hash.String()
}

func (c *cluster) blockHashBytes(i int, h int64) []byte {
	c.t.Helper()
	b, err := c.client(i).Block(context.Background(), &h)
	if err != nil {
		c.t.Fatalf("anchor %d block %d: %v", i, h, err)
	}
	return b.BlockID.Hash
}

func (c *cluster) sameHashes(at int64, live ...int) {
	c.t.Helper()
	want := c.appHash(live[0], at)
	for _, i := range live[1:] {
		if got := c.appHash(i, at); got != want {
			c.t.Fatalf("anchor %d AppHash at %d: %s, anchor %d: %s", i, at, got, live[0], want)
		}
	}
}

func (c *cluster) submit(i int, tx []byte) int64 {
	c.t.Helper()
	res, err := c.client(i).BroadcastTxCommit(context.Background(), tx)
	if err != nil || res.CheckTx.Code != 0 || res.TxResult.Code != 0 {
		c.t.Fatalf("submit: %v %+v", err, res)
	}
	return res.Height
}

func TestNetworkOfFour(t *testing.T) {
	c := newCluster(t, 4, 0, 0)
	c.waitHeight(0, 3)
	k := key(t, "member")
	h := c.submit(0, c.w.grant(&k, 1))
	for i := range 4 {
		c.waitHeight(i, h+1)
	}
	c.sameHashes(h+1, 0, 1, 2, 3)
	c.kill(3)
	stopped := c.height(0)
	c.waitHeight(0, stopped+3)
	k2 := key(t, "member 2")
	h2 := c.submit(1, c.w.grant(&k2, 2))
	c.start(3)
	c.waitHeight(3, h2+1)
	c.sameHashes(h2+1, 0, 1, 2, 3)
}

func TestQuietChain(t *testing.T) {
	root := key(t, "root")
	c := newClusterPaced(t, 4, 0, 0, pub(&root), &root, 0)
	c.waitHeight(0, 1)
	time.Sleep(3 * time.Second)
	idle := c.height(0)
	time.Sleep(14 * time.Second)
	if h := c.height(0); h != idle {
		t.Fatalf("an idle chain made blocks: %d -> %d", idle, h)
	}
	k := key(t, "member")
	c.w.time = uint64(time.Now().Unix())
	h := c.submit(0, c.w.grant(&k, 1))
	if h < idle+2 {
		t.Fatalf("the operation after silence went into block %d, the head was %d: no wake block", h, idle)
	}
	b, err := c.client(0).Block(context.Background(), &h)
	if err != nil {
		t.Fatal(err)
	}
	if lag := time.Since(b.Block.Time); lag > 15*time.Second {
		t.Fatalf("the operation's block is %v behind the clock", lag)
	}
	time.Sleep(4 * time.Second)
	settled := c.height(0)
	time.Sleep(5 * time.Second)
	if h := c.height(0); h != settled {
		t.Fatalf("the chain kept making blocks after the operation: %d -> %d", settled, h)
	}
}

func (c *cluster) validator(i int) op.ValidatorKey {
	c.t.Helper()
	var v op.ValidatorKey
	raw, err := hex.DecodeString(c.g.Anchors[i].Validator)
	if err != nil || len(raw) != len(v) {
		c.t.Fatal(err)
	}
	copy(v[:], raw)
	return v
}

func TestNetworkOfSeven(t *testing.T) {
	c := newCluster(t, 7, 1, 5)
	c.waitHeight(0, 3)
	h := c.submit(0, c.w.anchorSet([]op.ValidatorKey{c.validator(5), c.validator(6)}, nil, 1))
	c.waitHeight(0, h+3)
	vals, err := c.client(0).Validators(context.Background(), &[]int64{h + 3}[0], nil, nil)
	if err != nil || vals.Total != 5 {
		t.Fatalf("validators after the anchor set: %v %v", vals, err)
	}
	c.kill(5)
	c.kill(6)
	k := key(t, "member")
	h2 := c.submit(1, c.w.grant(&k, 2))
	c.waitHeight(0, max(h2+1, 12))
	if err := c.tn.Follower(7); err != nil {
		t.Fatal(err)
	}
	c.start(7)
	top := c.height(0) + 2
	c.waitHeight(7, top)
	c.sameHashes(top, 0, 1, 7)
	if _, base := c.status(7); base != 1 {
		t.Fatal("the follower did not replay from the genesis")
	}
}

func (c *cluster) freshAnchors() []fresh.Anchor {
	c.t.Helper()
	var as []fresh.Anchor
	for _, a := range c.g.Anchors {
		pk, err := a.Freshness.PubKey()
		if err != nil {
			c.t.Fatal(err)
		}
		p, err := sig.ParsePublicKey(pk.Alg, pk.Bytes)
		if err != nil {
			c.t.Fatal(err)
		}
		as = append(as, fresh.Anchor{ID: pk.ID(), Key: p})
	}
	return as
}

func (c *cluster) tlsClient(set []fresh.Anchor) *http.Client {
	tc := anchortls.Client([]byte(c.g.ChainID), func() ([]fresh.Anchor, error) { return set, nil }, time.Now)
	return &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{TLSClientConfig: tc}}
}

func (c *cluster) ask(nonce *fresh.Nonce) []fresh.Response {
	var out []fresh.Response
	cl := c.tlsClient(c.freshAnchors())
	for i := range c.tn.Anchors {
		res, err := cl.Post(c.tn.URL(i)+"/fresh", "application/cbor",
			bytes.NewReader(fresh.AppendRequest(nil, nonce)))
		if err != nil {
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(res.Body, 1024))
		res.Body.Close()
		if r, err := fresh.DecodeResponse(b); err == nil {
			out = append(out, r)
		}
	}
	return out
}

func TestServiceLimitsConnectionsPerSource(t *testing.T) {
	c := newCluster(t, 1, 0, 0)
	c.waitHeight(0, 2)
	addr := strings.TrimPrefix(c.tn.URL(0), "https://")
	held := 0
	for start := time.Now(); time.Since(start) < 15*time.Second; {
		if held = holdFromOneSource(t, addr, 17); held != 17 {
			break
		}
	}
	if held != 16 {
		t.Fatalf("%d of 17 connections from one source held, want 16", held)
	}
	client := c.tlsClient(c.freshAnchors())
	deadline := time.Now().Add(10 * time.Second)
	for {
		res, err := client.Get(c.tn.URL(0) + "/status")
		if err == nil {
			res.Body.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the service does not answer after the held connections closed: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func TestServiceServesSnapshot(t *testing.T) {
	c := newCluster(t, 1, 0, 1)
	c.waitHeight(0, 3)
	client := c.tlsClient(c.freshAnchors())
	q := codec.AppendArray(nil, 3)
	q = codec.AppendUint(codec.AppendUint(codec.AppendUint(q, 1<<62), 0), 0)
	deadline := time.Now().Add(20 * time.Second)
	for {
		res, err := client.Post(c.tn.URL(0)+"/snapshot", "application/cbor", bytes.NewReader(q))
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode == http.StatusOK {
			d := codec.NewDecoder(body)
			h, size, data := uint64(0), uint64(0), []byte(nil)
			if err = d.ArrayOf(3); err == nil {
				if h, err = d.Uint(); err == nil {
					if size, err = d.Uint(); err == nil {
						data, err = d.Bytes()
					}
				}
			}
			if err != nil || h < 1 || size != uint64(len(data)) {
				t.Fatalf("answer: %v height %d size %d len %d", err, h, size, len(data))
			}
			p := snapshot.DefaultParams()
			f, err := snapshot.DecodeFileV2(data, &p)
			if err != nil || f.Manifest.Height != h {
				t.Fatalf("the served file: %v height %d", err, f.Manifest.Height)
			}
			return
		}
		if res.StatusCode != http.StatusNotFound || time.Now().After(deadline) {
			t.Fatalf("no snapshot served: %d %s", res.StatusCode, body)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func holdFromOneSource(t *testing.T, addr string, n int) int {
	t.Helper()
	var conns []stdnet.Conn
	defer func() {
		for _, conn := range conns {
			conn.Close()
		}
	}()
	for range n {
		conn, err := stdnet.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, conn)
	}
	deadline := time.Now().Add(2 * time.Second)
	held := 0
	for _, conn := range conns {
		conn.SetReadDeadline(time.Now().Add(max(time.Until(deadline), 100*time.Millisecond)))
		if _, err := conn.Read(make([]byte, 1)); isTimeout(err) {
			held++
		}
	}
	return held
}

func TestFreshnessRounds(t *testing.T) {
	c := newCluster(t, 4, 0, 0)
	c.waitHeight(0, 3)
	rpc, err := rpchttp.NewWithClient(c.tn.URL(1), "/websocket", c.tlsClient(c.freshAnchors()))
	if err != nil {
		t.Fatal(err)
	}
	if st, err := rpc.Status(context.Background()); err != nil || st.SyncInfo.LatestBlockHeight < 3 {
		t.Fatalf("CometBFT RPC through the anchor's TLS service: %v", err)
	}
	stranger, err := sig.GenerateKey(sig.Ed25519, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sp := stranger.Public()
	if res, err := c.tlsClient([]fresh.Anchor{{ID: c.freshAnchors()[1].ID, Key: sp}}).Get(c.tn.URL(1) + "/status"); err == nil {
		res.Body.Close()
		t.Fatal("a certificate bound by another key was accepted")
	}
	if res, err := (&http.Client{Timeout: 2 * time.Second}).Get("http" + strings.TrimPrefix(c.tn.URL(1), "https") + "/status"); err == nil && res.StatusCode == http.StatusOK {
		res.Body.Close()
		t.Fatal("the service answered plain HTTP")
	}
	start := time.Now()
	clock := func() uint64 { return uint64(time.Since(start) / time.Second) }
	node, err := fresh.New(fresh.Params{TTL: 8, Slack: 2}, fresh.Saved{})
	if err != nil {
		t.Fatal(err)
	}
	now := func() time.Time {
		s := node.Saved()
		if !s.OK {
			return time.Now()
		}
		return time.Unix(int64(s.Head.Time+(clock()-s.Clock)+2), 0)
	}
	lc, err := NewLightCheck(chainID, light.TrustOptions{Period: time.Hour, Height: 2, Hash: c.blockHashBytes(0, 2)},
		c.tn.RPC(0), []string{c.tn.RPC(1), c.tn.RPC(2)}, LightConfig{Timeout: 5 * time.Second, ClockDrift: 10 * time.Second}, now)
	if err != nil {
		t.Fatal(err)
	}
	var boot fresh.BootID
	round := func() bool {
		var nonce fresh.Nonce
		rand.Read(nonce[:])
		sent, wall := clock(), uint64(time.Now().Unix())
		resps := c.ask(&nonce)
		head, quorum := fresh.Collect([]byte(chainID), &nonce, c.freshAnchors(), resps, lc.Check)
		t.Logf("round at %d s: %d responses, head %+v, quorum %v", clock(), len(resps), head, quorum)
		return node.Round(head, quorum, sent, boot, wall)
	}
	if !round() || !node.Fresh(node.Saved().Clock, boot) || node.Saved().Checked {
		t.Fatal("the first round must pass, save unchecked and make the node fresh by the wall clock")
	}
	time.Sleep(4500 * time.Millisecond)
	if !round() || !node.Fresh(node.Saved().Clock, boot) || !node.Saved().Checked {
		t.Fatal("the second round must replace the first and keep the node fresh")
	}
	c.kill(2)
	c.kill(3)
	time.Sleep(4500 * time.Millisecond)
	if round() {
		t.Fatal("a round without a quorum passed")
	}
	time.Sleep(8 * time.Second)
	if node.Fresh(clock(), boot) {
		t.Fatal("still fresh after TTL without a quorum")
	}
}

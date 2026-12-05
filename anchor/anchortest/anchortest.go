package anchortest

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"io"
	mrand "math/rand/v2"
	stdnet "net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	rpchttp "github.com/cometbft/cometbft/rpc/client/http"

	"github.com/crn4/writ/anchor"
	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/draft"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
)

const ChainID = "writ-test"

func Build(dir, anchorModule string) (string, error) {
	return BuildTags(dir, anchorModule, "")
}

func BuildTags(dir, anchorModule, tags string) (string, error) {
	bin := filepath.Join(dir, "writ-anchor")
	cmd := exec.Command("go", "build", "-p", "2", "-tags", tags, "-o", bin, "github.com/crn4/writ/cmd/writ-anchor")
	cmd.Dir, cmd.Stdout, cmd.Stderr = anchorModule, os.Stderr, os.Stderr
	return bin, cmd.Run()
}

func Key(t testing.TB, seed string) sig.PrivateKey {
	t.Helper()
	s := sha256.Sum256([]byte(seed))
	k, err := sig.NewPrivateKey(sig.Ed25519, s[:])
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func Pub(k *sig.PrivateKey) op.PubKey {
	p := k.Public()
	o, _ := op.NewPubKey(p.Alg(), p.AppendBytes(nil))
	return o
}

func FreeBase(t testing.TB, n int) int {
	t.Helper()
	for base := 30000 + mrand.IntN(20000); base < 60000; base += 3 * n {
		ok := true
		var ls []io.Closer
		for p := base; p < base+3*n && ok; p++ {
			l, err := stdnet.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
			ok = err == nil
			if ok {
				ls = append(ls, l)
				u, err := stdnet.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", p))
				ok = err == nil
				if ok {
					ls = append(ls, u)
				}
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

type Cluster struct {
	T     testing.TB
	TN    anchor.Testnet
	G     genesis.Genesis
	Root  sig.PrivateKey
	Time  uint64
	bin   string
	procs []*exec.Cmd
}

const defaultRenewal, defaultCommitMS = 10, 300

func New(t testing.TB, bin string, n int) *Cluster {
	t.Helper()
	return NewOn(t, bin, n, "127.0.0.1")
}

func NewOn(t testing.TB, bin string, n int, host string) *Cluster {
	t.Helper()
	return NewAt(t, bin, n, host, FreeBase(t, n))
}

func NewAt(t testing.TB, bin string, n int, host string, base int) *Cluster {
	t.Helper()
	return NewPaced(t, bin, n, host, base, defaultRenewal, defaultCommitMS)
}

func NewPaced(t testing.TB, bin string, n int, host string, base int, renewal, commitMS int64) *Cluster {
	t.Helper()
	root := Key(t, "root")
	c := generate(t, bin, n, host, base, Pub(&root), renewal, commitMS)
	c.Root = root
	return c
}

func NewRooted(t testing.TB, bin string, n int, root op.PubKey) *Cluster {
	t.Helper()
	return generate(t, bin, n, "127.0.0.1", FreeBase(t, n), root, defaultRenewal, defaultCommitMS)
}

func NewTuned(t testing.TB, bin string, n int, tune func(*anchor.Testnet)) *Cluster {
	t.Helper()
	root := Key(t, "root")
	c := generateTuned(t, bin, n, "127.0.0.1", FreeBase(t, n), Pub(&root), defaultRenewal, defaultCommitMS, tune)
	c.Root = root
	return c
}

func generate(t testing.TB, bin string, n int, host string, base int, root op.PubKey, renewal, commitMS int64) *Cluster {
	t.Helper()
	return generateTuned(t, bin, n, host, base, root, renewal, commitMS, nil)
}

func generateTuned(t testing.TB, bin string, n int, host string, base int, root op.PubKey, renewal, commitMS int64, tune func(*anchor.Testnet)) *Cluster {
	t.Helper()
	now := uint64(time.Now().Unix())
	g := genesis.Genesis{ChainID: ChainID, Time: now, Params: params.Default(), Threshold: 1, RootKeys: []genesis.Key{genesis.KeyOf(root)}}
	tn := anchor.Testnet{Dir: t.TempDir(), Anchors: n, Host: host, BasePort: base, CommitMS: commitMS, Renewal: renewal, SourceConns: 64}
	if tune != nil {
		tune(&tn)
	}
	if err := tn.Generate(&g); err != nil {
		t.Fatal(err)
	}
	c := Attach(t, bin, tn, g)
	c.Time = now
	for i := range n {
		c.Start(i)
	}
	return c
}

func Attach(t testing.TB, bin string, tn anchor.Testnet, g genesis.Genesis) *Cluster {
	c := &Cluster{T: t, TN: tn, G: g, bin: bin, procs: make([]*exec.Cmd, tn.Anchors)}
	t.Cleanup(func() {
		for i := range c.procs {
			c.Kill(i)
		}
		if t.Failed() {
			for i := range c.procs {
				if b, err := os.ReadFile(filepath.Join(c.TN.Home(i), "anchor.log")); err == nil {
					t.Logf("anchor %d log %s (%d bytes) tail:\n%s", i, c.TN.Home(i), len(b), b[max(0, len(b)-3000):])
				}
			}
		}
	})
	return c
}

func (c *Cluster) Start(i int) {
	c.T.Helper()
	cmd := exec.Command(c.bin, "run", c.TN.Home(i))
	cmd.Env = append(os.Environ(), "GOMAXPROCS=1")
	reaped(cmd)
	logf, err := os.Create(filepath.Join(c.TN.Home(i), "anchor.log"))
	if err != nil {
		c.T.Fatal(err)
	}
	cmd.Stdout, cmd.Stderr = logf, logf
	err = cmd.Start()
	logf.Close()
	if err != nil {
		c.T.Fatal(err)
	}
	c.procs[i] = cmd
}

func (c *Cluster) Kill(i int) {
	if p := c.procs[i]; p != nil {
		p.Process.Kill()
		p.Wait()
		c.procs[i] = nil
	}
}

func (c *Cluster) RPC(i int) string { return c.TN.RPC(i) }

func (c *Cluster) URL(i int) string { return c.TN.URL(i) }

func (c *Cluster) Anchors() ([]fresh.Anchor, error) {
	var out []fresh.Anchor
	for _, a := range c.G.Anchors {
		pk, err := a.Freshness.PubKey()
		if err != nil {
			return nil, err
		}
		p, err := sig.ParsePublicKey(pk.Alg, pk.Bytes)
		if err != nil {
			return nil, err
		}
		out = append(out, fresh.Anchor{ID: pk.ID(), Key: p})
	}
	return out, nil
}

func (c *Cluster) TLS() *tls.Config {
	return anchortls.Client([]byte(c.G.ChainID), c.Anchors, time.Now)
}

func (c *Cluster) Client(i int) *rpchttp.HTTP {
	c.T.Helper()
	cl, err := rpchttp.NewWithTimeout(c.TN.RPC(i), "/websocket", 5)
	if err != nil {
		c.T.Fatal(err)
	}
	return cl
}

func (c *Cluster) Height(i int) int64 {
	st, err := c.Client(i).Status(context.Background())
	if err != nil {
		return 0
	}
	return st.SyncInfo.LatestBlockHeight
}

func (c *Cluster) WaitHeight(i int, h int64) {
	c.T.Helper()
	deadline := time.Now().Add(90 * time.Second)
	for c.Height(i) < h {
		if time.Now().After(deadline) {
			c.T.Fatalf("anchor %d stuck at height %d, want %d", i, c.Height(i), h)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func (c *Cluster) BlockHash(i int, h int64) []byte {
	c.T.Helper()
	b, err := c.Client(i).Block(context.Background(), &h)
	if err != nil {
		c.T.Fatal(err)
	}
	return b.BlockID.Hash
}

func (c *Cluster) AppHash(i int, h int64) []byte {
	c.T.Helper()
	b, err := c.Client(i).Block(context.Background(), &h)
	if err != nil {
		c.T.Fatal(err)
	}
	return b.Block.AppHash
}

func (c *Cluster) Submit(i int, tx []byte) int64 {
	c.T.Helper()
	res, err := c.Client(i).BroadcastTxCommit(context.Background(), tx)
	if err != nil || res.CheckTx.Code != 0 || res.TxResult.Code != 0 {
		c.T.Fatalf("submit: %v %+v", err, res)
	}
	return res.Height
}

func (c *Cluster) Upgrade(i int, version, counter uint64) uint64 {
	c.T.Helper()
	at := uint64(time.Now().Unix()) + 12
	o := op.Op{Counter: counter, Kind: op.KindUpgrade}
	o.Body.Upgrade = op.Upgrade{Version: version, At: at}
	c.Submit(i, c.Sign(&o, true))
	return at
}

func (c *Cluster) WaitTime(i int, at uint64) int64 {
	c.T.Helper()
	deadline := time.Now().Add(90 * time.Second)
	for {
		st, err := c.Client(i).Status(context.Background())
		if err == nil && st.SyncInfo.LatestBlockTime.Unix() >= int64(at) {
			return st.SyncInfo.LatestBlockHeight
		}
		if time.Now().After(deadline) {
			c.T.Fatalf("anchor %d: no block at or after %d, height %d", i, at, c.Height(i))
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func (c *Cluster) Grant(subject *sig.PrivateKey, counter uint64) []byte {
	c.T.Helper()
	p, _ := op.NewPath("t1")
	a, _ := op.NewArea(op.AreaItem{Path: p, Subtree: true})
	caps, _ := op.NewCaps(op.Cap{Action: op.ActEnroll, Area: a})
	o := op.Op{Counter: counter, Kind: op.KindGrant}
	o.Body.Grant = op.Grant{Subject: Pub(subject), Label: []byte(fmt.Sprintf("admin%d", counter)), Caps: caps, NodeLimit: 2,
		DeviceLimit: 2, FactLimit: 20, Term: c.Time + 30*params.Day}
	return c.Sign(&o, true, subject)
}

func (c *Cluster) Sign(o *op.Op, root bool, signers ...*sig.PrivateKey) []byte {
	c.T.Helper()
	o.ChainID = []byte(ChainID)
	if o.NotAfter == 0 {
		o.NotAfter = uint64(time.Now().Unix()) + params.Day
	}
	lim := params.Default().Limits
	d, err := draft.New(o, op.KeyID{}, &lim)
	if err != nil {
		c.T.Fatal(err)
	}
	if root {
		if err := d.SignRoot(&c.Root, 0, 1, rand.Reader); err != nil {
			c.T.Fatal(err)
		}
	}
	for _, k := range signers {
		if _, err := d.Sign(k, rand.Reader); err != nil {
			c.T.Fatal(err)
		}
	}
	b, err := d.AppendEnvelope(nil, 1)
	if err != nil {
		c.T.Fatal(err)
	}
	return b
}

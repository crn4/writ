//go:build snapstand || scale

package anchor

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	rpchttp "github.com/cometbft/cometbft/rpc/client/http"

	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/internal/proctest"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
)

type standOptions struct {
	root  string
	host  string
	netns string
	env   []string
	tune  func(*NodeConfig)
}

type standAnchor struct {
	w      *testNet
	origin [sha256.Size]byte
	home   string
	log    string
	conf   NodeConfig
	cl     *rpchttp.HTTP
	url    string
	pid    int
	stop   func()
}

func startStand(t *testing.T, bin string, o standOptions) *standAnchor {
	t.Helper()
	root := key(t, o.root)
	w := &testNet{t: t, root: root, time: uint64(time.Now().Unix())}
	g := genesis.Genesis{ChainID: chainID, Time: w.time, Params: params.Default(), Threshold: 1, RootKeys: []genesis.Key{genesis.KeyOf(pub(&root))}}
	tn := Testnet{Dir: t.TempDir(), Anchors: 1, Host: o.host, BasePort: freeBase(t, 1), CommitMS: 1000, Renewal: 10}
	if err := tn.Generate(&g); err != nil {
		t.Fatal(err)
	}
	canon, err := genesis.Marshal(&g)
	if err != nil {
		t.Fatal(err)
	}
	home := tn.Home(0)
	nc, err := LoadNodeConfig(home)
	if err != nil {
		t.Fatal(err)
	}
	if o.tune != nil {
		o.tune(&nc)
	}
	if err := SaveNodeConfig(home, &nc); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "run", home)
	if o.netns != "" {
		cmd = exec.Command("ip", "netns", "exec", o.netns, bin, "run", home)
	}
	logPath := filepath.Join(home, "anchor.log")
	logf, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdout, cmd.Stderr = logf, logf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if len(o.env) > 0 {
		cmd.Env = append(os.Environ(), o.env...)
	}
	proctest.Child(cmd)
	err = cmd.Start()
	logf.Close()
	if err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			<-exited
		})
	}
	t.Cleanup(stop)
	tail := func() string {
		b, _ := os.ReadFile(logPath)
		return string(b[max(0, len(b)-3000):])
	}
	cl, err := rpchttp.New(tn.RPC(0), "/websocket")
	if err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(time.Minute); ; {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		st, err := cl.Status(ctx)
		cancel()
		if err == nil && st.SyncInfo.LatestBlockHeight >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the anchor does not start:\n%s", tail())
		}
		select {
		case err := <-exited:
			exited <- err
			t.Fatalf("the anchor exited at start (%v):\n%s", err, tail())
		case <-time.After(200 * time.Millisecond):
		}
	}
	return &standAnchor{w: w, origin: sha256.Sum256(canon), home: home, log: logPath, conf: nc, cl: cl, url: tn.URL(0), pid: cmd.Process.Pid, stop: stop}
}

func enrollCaps(t testing.TB) op.Caps {
	a, err := op.NewArea(op.AreaItem{Path: mustPath(t, "t1"), Subtree: true})
	if err != nil {
		t.Fatal(err)
	}
	caps, err := op.NewCaps(op.Cap{Action: op.ActEnroll, Area: a})
	if err != nil {
		t.Fatal(err)
	}
	return caps
}

func adminGrant(w *testNet, admin *sig.PrivateKey, counter uint64, label string, caps op.Caps, nodes, facts uint32) []byte {
	o := op.Op{ChainID: []byte(chainID), Counter: counter, NotAfter: uint64(time.Now().Unix()) + params.Day, Kind: op.KindGrant}
	o.Body.Grant = op.Grant{Subject: pub(admin), Label: []byte(label), Caps: caps, NodeLimit: nodes, DeviceLimit: 1, FactLimit: facts, Term: w.time + 30*params.Day}
	return w.sign(&o, admin)
}

func nodeEnroll(t testing.TB, w *testNet, admin *sig.PrivateKey, era, counter uint64, name string, tags op.Paths) []byte {
	n := key(t, "stand node "+name)
	if tags.Len() == 0 {
		var err error
		if tags, err = op.NewPaths(mustPath(t, "t1", name)); err != nil {
			t.Fatal(err)
		}
	}
	o := op.Op{ChainID: []byte(chainID), NotAfter: uint64(time.Now().Unix()) + params.Day, Author: pub(admin).ID(), HasEra: true,
		Era: op.EraRef{Counter: era}, Counter: counter, Kind: op.KindEnroll}
	o.Body.Enroll = op.Enroll{Node: pub(&n), WireGuard: sha256.Sum256([]byte(name)), Owner: op.Owner{Area: mustPath(t, "t1")}, Name: []byte(name), Tags: tags}
	return w.sign(&o, admin, &n)
}

func adminKey(t testing.TB, i uint64) sig.PrivateKey {
	return key(t, fmt.Sprintf("stand admin %d", i))
}

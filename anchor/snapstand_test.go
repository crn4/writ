//go:build snapstand

package anchor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cometbft/cometbft/crypto/ed25519"
	rpchttp "github.com/cometbft/cometbft/rpc/client/http"
	"github.com/cometbft/cometbft/types"

	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/internal/proctest"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/snapshot"
)

func standInt(name string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(name)); err == nil {
		return v
	}
	return def
}

type standRun struct {
	name      string
	intervals []float64
	snapshots []int64
	took      []string
}

func TestSnapshotStand(t *testing.T) {
	bin := os.Getenv("WRIT_ANCHOR_BIN")
	if bin == "" {
		t.Skip("WRIT_ANCHOR_BIN is not set")
	}
	admins, nodes, rate := standInt("WRIT_STAND_ADMINS", 1500), standInt("WRIT_STAND_NODES", 10), standInt("WRIT_STAND_RATE", 20)
	floor := uint64(standInt("WRIT_STAND_FLOOR", 300))
	var runs []standRun
	for _, on := range []bool{false, true} {
		runs = append(runs, standOnce(t, bin, on, admins, nodes, rate, floor))
	}
	for _, r := range runs {
		mean, p99, top := stats(r.intervals)
		t.Logf("%s: %d blocks, interval mean %.3f s, p99 %.3f s, max %.3f s; snapshots at %v; %v", r.name, len(r.intervals)+1, mean, p99, top,
			r.snapshots, r.took)
	}
	off, _, _ := stats(runs[0].intervals)
	on, _, _ := stats(runs[1].intervals)
	if !slices.ContainsFunc(runs[1].snapshots, func(h int64) bool { return h > 1 }) {
		t.Fatal("no snapshot written under load (beyond the first block's)")
	}
	if math.Abs(on-off) > 0.05*off {
		t.Fatalf("mean block interval with snapshots %.3f s, without %.3f s", on, off)
	}
}

func stats(xs []float64) (float64, float64, float64) {
	s := slices.Clone(xs)
	slices.Sort(s)
	var sum float64
	for _, x := range s {
		sum += x
	}
	return sum / float64(len(s)), s[len(s)*99/100], s[len(s)-1]
}

func standOnce(t *testing.T, bin string, on bool, admins, nodes, rate int, floor uint64) standRun {
	name := "without snapshots"
	if on {
		name = "with snapshots"
	}
	root := key(t, "stand root")
	w := &testNet{t: t, root: root, time: uint64(time.Now().Unix())}
	g := genesis.Genesis{ChainID: chainID, Time: w.time, Params: params.Default(), Threshold: 1, RootKeys: []genesis.Key{genesis.KeyOf(pub(&root))}}
	tn := Testnet{Dir: t.TempDir(), Anchors: 1, Host: "127.0.0.1", BasePort: freeBase(t, 1), CommitMS: 1000, Renewal: 10}
	if err := tn.Generate(&g); err != nil {
		t.Fatal(err)
	}
	home := tn.Home(0)
	nc, err := LoadNodeConfig(home)
	if err != nil {
		t.Fatal(err)
	}
	nc.App.SnapshotOps, nc.App.SnapshotSeconds, nc.App.SnapshotMinSeconds = 1<<30, 1<<40, floor
	if on {
		nc.App.SnapshotOps, nc.App.SnapshotSeconds = standInt("WRIT_STAND_SNAPSHOT_OPS", 5000), 86400
	}
	if err := SaveNodeConfig(home, &nc); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "run", home)
	proctest.Child(cmd)
	logf, err := os.Create(filepath.Join(home, "anchor.log"))
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdout, cmd.Stderr = logf, logf
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	cl, err := rpchttp.New(tn.RPC(0), "/websocket")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for deadline := time.Now().Add(time.Minute); ; {
		if st, err := cl.Status(ctx); err == nil && st.SyncInfo.LatestBlockHeight >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the anchor does not start")
		}
		time.Sleep(200 * time.Millisecond)
	}
	st, _ := cl.Status(ctx)
	from := st.SyncInfo.LatestBlockHeight
	tick := time.NewTicker(time.Second / time.Duration(rate))
	defer tick.Stop()
	send := func(tx []byte) {
		<-tick.C
		res, err := cl.BroadcastTxSync(ctx, tx)
		if err != nil || res.Code != 0 {
			t.Fatalf("broadcast: %v %+v", err, res)
		}
	}
	a, _ := op.NewArea(op.AreaItem{Path: mustPath(t, "t1"), Subtree: true})
	caps, _ := op.NewCaps(op.Cap{Action: op.ActEnroll, Area: a})
	keys := make([]sig.PrivateKey, admins)
	for i := range admins {
		keys[i] = key(t, fmt.Sprintf("stand admin %d", i))
		o := op.Op{ChainID: []byte(chainID), Counter: uint64(i + 1), NotAfter: uint64(time.Now().Unix()) + params.Day, Kind: op.KindGrant}
		o.Body.Grant = op.Grant{Subject: pub(&keys[i]), Label: []byte(fmt.Sprintf("admin%d", i)), Caps: caps, NodeLimit: uint32(nodes),
			DeviceLimit: 1, FactLimit: uint32(2*nodes + 4), Term: w.time + 30*params.Day}
		send(w.sign(&o, &keys[i]))
	}
	for j := range nodes {
		for i := range admins {
			n := key(t, fmt.Sprintf("stand node %d %d", i, j))
			name := fmt.Sprintf("n%d-%d", i, j)
			tags, _ := op.NewPaths(mustPath(t, "t1", name))
			o := op.Op{ChainID: []byte(chainID), NotAfter: uint64(time.Now().Unix()) + params.Day, Author: pub(&keys[i]).ID(), HasEra: true,
				Era: op.EraRef{Counter: uint64(i + 1)}, Counter: uint64(j + 1), Kind: op.KindEnroll}
			o.Body.Enroll = op.Enroll{Node: pub(&n), WireGuard: sha256.Sum256([]byte(name)), Owner: op.Owner{Area: mustPath(t, "t1")}, Name: []byte(name), Tags: tags}
			send(w.sign(&o, &keys[i], &n))
		}
	}
	time.Sleep(15 * time.Second)
	st, _ = cl.Status(ctx)
	to := st.SyncInfo.LatestBlockHeight
	var times []time.Time
	for lo := from; lo <= to; lo += 20 {
		info, err := cl.BlockchainInfo(ctx, lo, min(lo+19, to))
		if err != nil {
			t.Fatal(err)
		}
		for k := len(info.BlockMetas) - 1; k >= 0; k-- {
			times = append(times, info.BlockMetas[k].Header.Time)
		}
	}
	r := standRun{name: name}
	for k := 1; k < len(times); k++ {
		r.intervals = append(r.intervals, times[k].Sub(times[k-1]).Seconds())
	}
	hs, err := (&Store{dir: nc.App.Dir}).Heights()
	if err != nil {
		t.Fatal(err)
	}
	r.snapshots = hs
	canon, err := genesis.Marshal(&g)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hs {
		standVerify(t, cl, filepath.Join(nc.App.Dir, fmt.Sprintf("%020d%s", h, snapshotExt)), h, sha256.Sum256(canon))
	}
	b, _ := os.ReadFile(filepath.Join(home, "anchor.log"))
	for _, line := range strings.Split(string(b), "\n") {
		if strings.Contains(line, "snapshot written") || strings.Contains(line, "snapshot is not written") {
			r.took = append(r.took, line[strings.Index(line, "]")+1:])
		}
	}
	return r
}

func standVerify(t *testing.T, cl *rpchttp.HTTP, path string, h int64, origin [32]byte) {
	t.Helper()
	ctx := context.Background()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	at, err := cl.Header(ctx, &h)
	if err != nil {
		t.Fatal(err)
	}
	next := h + 1
	nh, err := cl.Header(ctx, &next)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(nh.Header.LastBlockID.Hash, at.Header.Hash()) {
		t.Fatalf("header %d does not follow %d", next, h)
	}
	p := snapshot.DefaultParams()
	res, err := snapshot.Verify(b, &snapshot.Trust{OriginGenesis: origin, ChainID: []byte(at.Header.ChainID), Height: uint64(h),
		Time: uint64(at.Header.Time.Unix()), AppHash: [32]byte(nh.Header.AppHash), HasAppHash: true}, &p)
	if err != nil {
		t.Fatalf("the snapshot at %d fails the client check: %v", h, err)
	}
	var vals []*types.Validator
	for c := res.AnchorsPrev.Cursor(); c.Next(); {
		v := c.Anchor().Validator
		vals = append(vals, types.NewValidator(ed25519.PubKey(slices.Clone(v[:])), 1))
	}
	if got := types.NewValidatorSet(vals).Hash(); !slices.Equal(got, nh.Header.ValidatorsHash) {
		t.Fatalf("the anchor set of the snapshot at %d is not the one of header %d: %s", h, next, hex.EncodeToString(got))
	}
	t.Logf("snapshot %d: %d bytes, %d records, %d operations, client check %v", h, len(b), res.Report.Records, res.Report.Ops, res.Report.Time)
}

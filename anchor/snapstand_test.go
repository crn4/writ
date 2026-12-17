//go:build snapstand

package anchor

import (
	"context"
	"encoding/hex"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cometbft/cometbft/crypto/ed25519"
	rpchttp "github.com/cometbft/cometbft/rpc/client/http"
	"github.com/cometbft/cometbft/types"

	"github.com/crn4/writ/op"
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
	a := startStand(t, bin, standOptions{root: "stand root", host: "127.0.0.1", tune: func(nc *NodeConfig) {
		nc.App.SnapshotOps, nc.App.SnapshotSeconds, nc.App.SnapshotMinSeconds = 1<<30, 1<<40, floor
		if on {
			nc.App.SnapshotOps, nc.App.SnapshotSeconds = standInt("WRIT_STAND_SNAPSHOT_OPS", 5000), 86400
		}
	}})
	defer a.stop()
	w, cl, nc := a.w, a.cl, a.conf
	ctx := context.Background()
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
	caps := enrollCaps(t)
	keys := make([]sig.PrivateKey, admins)
	for i := range admins {
		keys[i] = adminKey(t, uint64(i))
		send(adminGrant(w, &keys[i], uint64(i+1), fmt.Sprintf("admin%d", i), caps, uint32(nodes), uint32(2*nodes+4)))
	}
	for j := range nodes {
		for i := range admins {
			send(nodeEnroll(t, w, &keys[i], uint64(i+1), uint64(j+1), fmt.Sprintf("n%d-%d", i, j), op.Paths{}))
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
	for _, h := range hs {
		standVerify(t, cl, filepath.Join(nc.App.Dir, fmt.Sprintf("%020d%s", h, snapshotExt)), h, a.origin)
	}
	b, _ := os.ReadFile(a.log)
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

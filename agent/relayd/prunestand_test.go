//go:build snapstand

package relayd

import (
	"context"
	"encoding/hex"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/anchor"
	"github.com/crn4/writ/anchor/anchortest"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/follow"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/params"
)

func TestPrunedAnchorsStand(t *testing.T) {
	const archive = 0
	pruners := []int{1, 2, 3}
	short := anchortest.BuildTemp(t, "retainshort")
	cliBin := filepath.Join(t.TempDir(), "writ")
	build := exec.Command("go", "build", "-o", cliBin, "github.com/crn4/writ/cmd/writ")
	build.Stdout, build.Stderr = os.Stderr, os.Stderr
	if err := build.Run(); err != nil {
		t.Fatal(err)
	}
	root := anchortest.Key(t, "root")
	now := uint64(time.Now().Unix())
	g := genesis.Genesis{ChainID: anchortest.ChainID, Time: now, Params: params.Default(), Threshold: 1, RootKeys: []genesis.Key{genesis.KeyOf(anchortest.Pub(&root))}}
	base := anchortest.FreeBase(t, 5)
	tn := anchor.Testnet{Dir: t.TempDir(), Anchors: 4, Host: "127.0.0.1", BasePort: base, CommitMS: 300, Renewal: 1, Snapshots: 1, Keep: 2, SourceConns: 64}
	if err := tn.Generate(&g); err != nil {
		t.Fatal(err)
	}
	for _, i := range pruners {
		nc, err := anchor.LoadNodeConfig(tn.Home(i))
		if err != nil {
			t.Fatal(err)
		}
		nc.App.Retain, nc.App.RetainSeconds = true, 4
		if i == 3 {
			nc.App.RetainSeconds, nc.App.RetainBytes = 3600, 1
		}
		if err := anchor.SaveNodeConfig(tn.Home(i), &nc); err != nil {
			t.Fatal(err)
		}
	}
	c := anchortest.Attach(t, short, tn, g)
	c.Root, c.Time = root, now
	for i := range 4 {
		c.Start(i)
	}
	c.WaitHeight(0, 3)
	counter := uint64(0)
	grant := func(at int) {
		counter++
		k := anchortest.Key(t, fmt.Sprintf("admin %d", counter))
		c.Submit(at, c.Grant(&k, counter))
	}
	for range 3 {
		grant(1)
	}
	c.WaitHeight(1, c.Height(1)+2)
	gb, err := genesis.Marshal(&g)
	if err != nil {
		t.Fatal(err)
	}
	gen := filepath.Join(t.TempDir(), "genesis.json")
	if err := os.WriteFile(gen, gb, 0o600); err != nil {
		t.Fatal(err)
	}
	urls := func(is ...int) []config.Anchor {
		var out []config.Anchor
		for _, i := range is {
			out = append(out, config.Anchor{URL: c.URL(i)})
		}
		return out
	}
	type started struct {
		log *logLines
		up  time.Duration
		err string
	}
	run := func(dir string, anchors []config.Anchor, trusted int64, hash []byte, wantUp bool) started {
		cfg := config.DefaultRelay()
		cfg.Dir, cfg.Genesis = dir, gen
		cfg.Anchors = anchors
		cfg.Light.TrustHeight, cfg.Light.TrustHash = trusted, hex.EncodeToString(hash)
		cfg.Light.ClockDrift, cfg.Light.Snapshot = config.Duration(60*time.Second), true
		cfg.Freshness.TTL, cfg.Freshness.Slack, cfg.Freshness.Timeout = config.Duration(8*time.Second), config.Duration(12*time.Second), config.Duration(2*time.Second)
		cfg.Freshness.Lag = config.Duration(8 * time.Second)
		cfg.Loop.Tick, cfg.Loop.Step = config.Duration(300*time.Millisecond), config.Duration(2*time.Second)
		cfg.Relay.Listen = "127.0.0.1:0"
		log := &logLines{}
		start := time.Now()
		r, err := Open(context.Background(), cfg, slog.New(log))
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- r.Run(ctx) }()
		defer func() {
			cancel()
			<-done
		}()
		var up time.Duration
		if wantUp {
			within(t, 60*time.Second, "relay up", r.Up)
			up = time.Since(start)
		} else {
			var errs []string
			for end := time.Now().Add(8 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
				st := r.d.Status()
				if st.Up {
					t.Fatalf("the relay is up with no anchor holding its blocks: %v", log.lines)
				}
				if len(errs) == 0 || errs[len(errs)-1] != st.Err {
					errs = append(errs, st.Err)
				}
			}
			return started{log, up, strings.Join(errs, " | ")}
		}
		return started{log, up, ""}
	}
	height := func(dir string) uint64 {
		l, err := ledger.Open(filepath.Join(dir, "ledger"), fold.Ed25519P256{})
		if err != nil {
			t.Fatal(err)
		}
		return l.Height()
	}
	earliest := func(i int) int64 {
		st, err := c.Client(i).Status(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return st.SyncInfo.EarliestBlockHeight
	}

	dirA, dirB := t.TempDir(), t.TempDir()
	first := c.Height(1) - 1
	firstHash := c.BlockHash(1, first)
	run(dirA, urls(1, 2, 3, archive), first, firstHash, true)
	run(dirB, urls(1, 2, 3, archive), first, firstHash, true)
	old := max(height(dirA), height(dirB))
	oldHash := c.BlockHash(1, int64(old))
	oldTrust := fmt.Sprintf("%d:%x", old, oldHash)
	t.Logf("relays at %d", old)

	deadline := time.Now().Add(3 * time.Minute)
	for {
		low := earliest(pruners[0])
		for _, i := range pruners[1:] {
			low = min(low, earliest(i))
		}
		if low > int64(old)+1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the pruning anchors kept the blocks above the relays' ledgers at %d: lowest base %d", old, low)
		}
		grant(1)
		time.Sleep(time.Second)
	}
	if e := earliest(archive); e != 1 {
		t.Fatalf("the archive deleted blocks: base %d", e)
	}
	bytesLog, err := os.ReadFile(filepath.Join(tn.Home(3), "anchor.log"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(bytesLog), "blocks and snapshots kept") {
		t.Fatal("the anchor bounded by bytes logged nothing about what it keeps")
	}
	t.Logf("bases: archive %d, by time %d and %d, by bytes %d (window 1 h)", earliest(archive), earliest(1), earliest(2), earliest(3))

	c.WaitHeight(1, c.Height(1)+1)
	s := run(dirA, urls(1, 2, 3, archive), first, firstHash, true)
	if s.log.has("started from a snapshot") || s.log.has("no ledger taken from a snapshot") {
		t.Fatalf("a relay with its old trusted block took a snapshot instead of climbing through the archive: %v", s.log.lines)
	}
	if h := height(dirA); h <= old {
		t.Fatalf("a relay with its old trusted block stayed at %d below the pruned anchors' base", h)
	}
	c.WaitHeight(1, c.Height(1)+2)
	top := c.Height(1) - 1
	s = run(dirA, urls(1, 2, 3, archive), top, c.BlockHash(1, top), true)
	if !s.log.has("started from a snapshot beside the ledger below the trusted block") {
		t.Fatalf("a relay below a new trusted block did not start from a snapshot beside its ledger: %v", s.log.lines)
	}
	if h := height(dirA); h < uint64(top) {
		t.Fatalf("the relay stayed at %d", h)
	}

	cli := func(home string, args ...string) (string, error) {
		cmd := exec.Command(cliBin, args...)
		cmd.Env = append(os.Environ(), "WRIT_HOME="+home)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	comet := filepath.Join(tn.Home(1), "config", "genesis.json")
	rpcs := func(is ...int) string {
		var out []string
		for _, i := range is {
			out = append(out, c.URL(i))
		}
		return strings.Join(out, ",")
	}
	viaArchive := t.TempDir()
	if out, err := cli(viaArchive, "chain", "init", "-genesis", comet, "-rpc", rpcs(1, 2, 3, archive)); err != nil {
		t.Fatalf("CLI from the genesis with the archive: %v\n%s", err, out)
	}
	if out, err := cli(viaArchive, "chain", "sync"); err != nil {
		t.Fatalf("CLI sync with the archive: %v\n%s", err, out)
	}

	c.Kill(archive)
	s = run(dirB, urls(1, 2, 3), first, firstHash, false)
	if !s.log.has("follow err="+follow.ErrBelowBase.Error()) || !strings.Contains(s.err, follow.ErrBelowBase.Error()) {
		t.Fatalf("a relay below every anchor's base did not say so: status %q, log %v", s.err, s.log.lines)
	}
	if s.log.has("started from a snapshot") {
		t.Fatalf("a relay started from a snapshot with no newer trusted block: %v", s.log.lines)
	}

	noArchive := t.TempDir()
	out, err := cli(noArchive, "chain", "init", "-genesis", comet, "-rpc", rpcs(1, 2, 3))
	if err == nil {
		var more string
		more, err = cli(noArchive, "chain", "sync")
		out += more
	}
	if err == nil || !strings.Contains(out, "-trust HEIGHT:HASH with a block another home's writ chain sync verified") {
		t.Fatalf("CLI from the genesis without the archive: %v\n%s", err, out)
	}

	c.WaitHeight(1, c.Height(1)+1)
	trusted := c.Height(1) - 1
	s = run(dirB, urls(1, 2, 3, archive), trusted, c.BlockHash(1, trusted), true)
	if !s.log.has("started from a snapshot beside the ledger below the trusted block") {
		t.Fatalf("the relay below the base did not start again from a snapshot: %v", s.log.lines)
	}
	t.Logf("relay below the base, new trusted block %d: up in %v", trusted, s.up.Round(time.Millisecond))
	if s.up > 5*time.Second {
		t.Fatalf("the relay took %v from a new trusted block to up, over 5 s", s.up)
	}
	if h := height(dirB); h < uint64(trusted) {
		t.Fatalf("the relay at %d, below the trusted block %d", h, trusted)
	}

	fresh := func() string {
		c.WaitHeight(1, c.Height(1)+1)
		h := c.Height(1) - 1
		return fmt.Sprintf("%d:%x", h, c.BlockHash(1, h))
	}
	fromSnap := t.TempDir()
	if out, err := cli(fromSnap, "chain", "init", "-genesis", comet, "-rpc", rpcs(1, 2, 3), "-trust", fresh()); err != nil {
		t.Fatalf("CLI from a snapshot of the pruned anchors: %v\n%s", err, out)
	}
	if out, err := cli(fromSnap, "chain", "sync"); err != nil {
		t.Fatalf("CLI sync from a snapshot: %v\n%s", err, out)
	}

	join := func(trust string) (string, string, error) {
		dir := t.TempDir()
		if out, err := exec.Command(short, "keys", "-dir", dir, "-n", "1").CombinedOutput(); err != nil {
			t.Fatalf("keys: %v\n%s", err, out)
		}
		home := filepath.Join(dir, "anchor-0")
		var peers, pulse []string
		for _, i := range pruners {
			peers = append(peers, fmt.Sprintf("%s@127.0.0.1:%d", tn.NodeIDs()[i], base+3*i))
			pulse = append(pulse, c.URL(i))
		}
		at := func(k int) string { return fmt.Sprintf("127.0.0.1:%d", base+12+k) }
		out, err := exec.Command(short, "init", home, "-join", "-trust", trust, "-genesis", gen,
			"-peers", strings.Join(peers, ","), "-pulse-peers", strings.Join(pulse, ","), "-endpoint", fmt.Sprintf("203.0.113.9:%d", base+14),
			"-p2p", fmt.Sprintf("tcp://0.0.0.0:%d", base+12), "-rpc", "tcp://"+at(1), "-service", "tcp://"+at(2), "-reflect", "udp://"+at(2)).CombinedOutput()
		return home, string(out), err
	}
	if _, out, err := join(fresh()); err != nil || !strings.Contains(out, "started from a snapshot at height ") {
		t.Fatalf("init -join from the pruned anchors with a recent trusted block: %v\n%s", err, out)
	}
	home, out, err := join(oldTrust)
	if err == nil || !strings.Contains(out, ", chain writ-test with 4 anchors") || !strings.Contains(out, follow.ErrBelowBase.Error()) {
		t.Fatalf("init -join with a trusted block below the pruned anchors' base: %v\n%s", err, out)
	}
	if _, err := os.Lstat(filepath.Join(home, anchor.NodeFile)); err == nil {
		t.Fatal("a refused init -join left node.json")
	}
	t.Logf("init -join with an old trusted block: %s", strings.TrimSpace(out))
}

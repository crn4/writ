//go:build scale && linux

package anchor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	rpchttp "github.com/cometbft/cometbft/rpc/client/http"

	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/internal/proctest"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/snapstart"
)

func scaleInt(t *testing.T, name string, def int) int {
	v := os.Getenv(name)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		t.Fatalf("%s: %q", name, v)
	}
	return n
}

func scaleStr(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

func percentile(done []time.Duration, failed, p int) string {
	total := len(done) + failed
	if total == 0 {
		return "-"
	}
	rank := max(1, (total*p+99)/100)
	if rank > len(done) {
		return "not reached"
	}
	s := slices.Clone(done)
	slices.Sort(s)
	return s[rank-1].Round(time.Millisecond).String()
}

const rpcTimeout = 10 * time.Second

func rpcCtx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), rpcTimeout)
}

type scaleAnchor struct {
	t   *testing.T
	w   *testNet
	cl  *rpchttp.HTTP
	url string
}

func startScaleAnchor(t *testing.T, bin string) *scaleAnchor {
	root := key(t, "scale root")
	w := &testNet{t: t, root: root, time: uint64(time.Now().Unix())}
	g := genesis.Genesis{ChainID: chainID, Time: w.time, Params: params.Default(), Threshold: 1, RootKeys: []genesis.Key{genesis.KeyOf(pub(&root))}}
	tn := Testnet{Dir: t.TempDir(), Anchors: 1, Host: scaleStr("SCALE_HOST", "127.0.0.1"), BasePort: freeBase(t, 1), CommitMS: 1000, Renewal: 10}
	if err := tn.Generate(&g); err != nil {
		t.Fatal(err)
	}
	home := tn.Home(0)
	nc, err := LoadNodeConfig(home)
	if err != nil {
		t.Fatal(err)
	}
	nc.App.SnapshotOps, nc.App.SnapshotSeconds, nc.App.SnapshotMinSeconds = scaleInt(t, "SCALE_SNAPSHOT_OPS", 5000), 86400, 1
	nc.Blocks.SourceRequests = scaleInt(t, "SCALE_PER_SOURCE", nc.Blocks.SourceRequests)
	if v := scaleInt(t, "SCALE_LIGHT_KIB", 0); v > 0 {
		nc.Blocks.LightBytes = v << 10
	}
	nc.ServiceSourceConns = scaleInt(t, "SCALE_SOURCE_CONNS", nc.ServiceSourceConns)
	nc.RPCSourceRequests = scaleInt(t, "SCALE_RPC_PER_SOURCE", nc.RPCSourceRequests)
	if err := nc.Validate(); err != nil {
		t.Fatalf("the stand's node.json: %v", err)
	}
	if err := SaveNodeConfig(home, &nc); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "run", home)
	if ns := os.Getenv("SCALE_ANCHOR_NETNS"); ns != "" {
		cmd = exec.Command("ip", "netns", "exec", ns, bin, "run", home)
	}
	logf, err := os.Create(filepath.Join(home, "anchor.log"))
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdout, cmd.Stderr = logf, logf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	proctest.Child(cmd)
	err = cmd.Start()
	logf.Close()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); cmd.Wait() })
	cl, err := rpchttp.New(tn.RPC(0), "/websocket")
	if err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(time.Minute); ; {
		ctx, cancel := rpcCtx()
		st, err := cl.Status(ctx)
		cancel()
		if err == nil && st.SyncInfo.LatestBlockHeight >= 2 {
			break
		}
		if time.Now().After(deadline) {
			log, _ := os.ReadFile(filepath.Join(home, "anchor.log"))
			t.Fatalf("the anchor does not start:\n%s", log[max(0, len(log)-3000):])
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Logf("anchor: per source %d, light %d, source conns %d, rpc per source %d", nc.Blocks.SourceRequests, nc.Blocks.LightBytes, nc.ServiceSourceConns, nc.RPCSourceRequests)
	return &scaleAnchor{t: t, w: w, cl: cl, url: tn.URL(0)}
}

func (a *scaleAnchor) height() int64 {
	ctx, cancel := rpcCtx()
	defer cancel()
	st, err := a.cl.Status(ctx)
	if err != nil {
		a.t.Fatal(err)
	}
	return st.SyncInfo.LatestBlockHeight
}

type bulkStats struct {
	sent, full, race atomic.Int64
	txs              int
	blocks           int
	sizes            []int
	took             time.Duration
}

func (a *scaleAnchor) send(tx []byte, s *bulkStats) error {
	for try := 0; try < 1200; try++ {
		ctx, cancel := rpcCtx()
		res, err := a.cl.BroadcastTxSync(ctx, tx)
		cancel()
		switch {
		case err == nil && res.Code == 0:
			s.sent.Add(1)
			return nil
		case err != nil && strings.Contains(err.Error(), "mempool is full"), err == nil && strings.Contains(res.Log, "mempool is full"):
			s.full.Add(1)
			time.Sleep(50 * time.Millisecond)
		case err == nil && strings.Contains(res.Log, "wrong counter") && try < 50:
			s.race.Add(1)
			time.Sleep(200 * time.Millisecond)
		case err == nil:
			return fmt.Errorf("refused: code %d %s", res.Code, res.Log)
		default:
			return fmt.Errorf("broadcast: %w", err)
		}
	}
	return errors.New("the mempool stayed full")
}

func (a *scaleAnchor) waitIncluded(from int64, s *bulkStats, limit time.Duration) {
	deadline := time.Now().Add(limit)
	next := from + 1
	for want := int(s.sent.Load()); s.txs < want; {
		if time.Now().After(deadline) {
			a.t.Fatalf("only %d of %d operations included in %v", s.txs, want, limit)
		}
		top := a.height()
		for next <= top {
			to := min(next+19, top)
			ctx, cancel := rpcCtx()
			info, err := a.cl.BlockchainInfo(ctx, next, to)
			cancel()
			if err != nil {
				a.t.Fatal(err)
			}
			for k := len(info.BlockMetas) - 1; k >= 0; k-- {
				m := info.BlockMetas[k]
				s.txs += m.NumTxs
				s.blocks++
				if m.NumTxs > 0 {
					s.sizes = append(s.sizes, m.BlockSize)
				}
			}
			next = to + 1
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func (a *scaleAnchor) bulk(admins, nodes, senders int) {
	t := a.t
	ar, err := op.NewArea(op.AreaItem{Path: mustPath(t, "t1"), Subtree: true})
	if err != nil {
		t.Fatal(err)
	}
	caps, err := op.NewCaps(op.Cap{Action: op.ActEnroll, Area: ar})
	if err != nil {
		t.Fatal(err)
	}
	keys := make([]sig.PrivateKey, admins)
	grants := make([][]byte, admins)
	for i := range admins {
		keys[i] = key(t, fmt.Sprintf("scale admin %d", i))
		o := op.Op{ChainID: []byte(chainID), Counter: uint64(i + 1), NotAfter: uint64(time.Now().Unix()) + params.Day, Kind: op.KindGrant}
		o.Body.Grant = op.Grant{Subject: pub(&keys[i]), Label: []byte(fmt.Sprintf("admin%d", i)), Caps: caps, NodeLimit: uint32(nodes),
			DeviceLimit: 1, FactLimit: uint32(2*nodes + 4), Term: a.w.time + 30*params.Day}
		grants[i] = a.w.sign(&o, &keys[i])
	}
	enrolls := make([][][]byte, admins)
	for i := range admins {
		for j := range nodes {
			n := key(t, fmt.Sprintf("scale node %d %d", i, j))
			name := fmt.Sprintf("n%d-%d", i, j)
			tags, err := op.NewPaths(mustPath(t, "t1", name))
			if err != nil {
				t.Fatal(err)
			}
			o := op.Op{ChainID: []byte(chainID), NotAfter: uint64(time.Now().Unix()) + params.Day, Author: pub(&keys[i]).ID(), HasEra: true,
				Era: op.EraRef{Counter: uint64(i + 1)}, Counter: uint64(j + 1), Kind: op.KindEnroll}
			o.Body.Enroll = op.Enroll{Node: pub(&n), WireGuard: sha256.Sum256([]byte(name)), Owner: op.Owner{Area: mustPath(t, "t1")}, Name: []byte(name), Tags: tags}
			enrolls[i] = append(enrolls[i], a.w.sign(&o, &keys[i], &n))
		}
	}
	gs := &bulkStats{}
	from := a.height()
	for _, g := range grants {
		if err := a.send(g, gs); err != nil {
			t.Fatal(err)
		}
	}
	a.waitIncluded(from, gs, 10*time.Minute)
	s := &bulkStats{}
	from = a.height()
	start := time.Now()
	var wg sync.WaitGroup
	errs := make(chan error, senders)
	for w := range senders {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := w; i < admins; i += senders {
				for _, tx := range enrolls[i] {
					if err := a.send(tx, s); err != nil {
						errs <- err
						return
					}
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if t.Failed() {
		t.FailNow()
	}
	sendTook := time.Since(start)
	a.waitIncluded(from, s, 30*time.Minute)
	s.took = time.Since(start)
	t.Logf("bulk: %d grants in %d blocks; %d enrolls from %d admins by %d senders: sent in %v, all included in %v over %d blocks; mempool full %d times, wrong counter retried %d; block sizes max %d, median %d",
		admins, gs.blocks, admins*nodes, admins, senders, sendTook.Round(time.Millisecond), s.took.Round(time.Millisecond), s.blocks, s.full.Load(), s.race.Load(),
		slices.Max(append(s.sizes, 0)), median(s.sizes))
}

func median(xs []int) int {
	if len(xs) == 0 {
		return 0
	}
	s := slices.Clone(xs)
	slices.Sort(s)
	return s[len(s)/2]
}

func smallReceive(_, _ string, c syscall.RawConn) error {
	var err error
	c.Control(func(fd uintptr) { err = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, 1) })
	return err
}

func scaleClient(src net.IP, slow bool) *http.Client {
	d := &net.Dialer{LocalAddr: &net.TCPAddr{IP: src}, Timeout: 10 * time.Second}
	if slow {
		d.Control = smallReceive
	}
	return anchortls.NewClient(&tls.Config{InsecureSkipVerify: true}, anchortls.Options{Dial: d.DialContext, IdleConns: 1, MaxConns: 4})
}

type startStats struct {
	mu                         sync.Mutex
	done                       []time.Duration
	failed                     int
	busy, closed, other, below atomic.Int64
	tries, downloads           atomic.Int64
	firstOther                 atomic.Pointer[string]
	bytes                      atomic.Int64
}

func classify(err error, s *startStats) {
	switch msg := err.Error(); {
	case strings.Contains(msg, "429 Too Many Requests"):
		s.busy.Add(1)
	case errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET) || strings.Contains(msg, "EOF") || strings.Contains(msg, "reset") || strings.Contains(msg, "broken pipe"):
		s.closed.Add(1)
	default:
		s.other.Add(1)
		s.firstOther.CompareAndSwap(nil, &msg)
	}
}

func retried[T any](ctx context.Context, policy string, s *startStats, f func() (T, error)) (T, error) {
	for {
		s.tries.Add(1)
		v, err := f()
		if errors.Is(err, snapstart.ErrBelowBase) {
			s.below.Add(1)
			return v, err
		}
		if err == nil {
			return v, nil
		}
		classify(err, s)
		if policy == "none" || ctx.Err() != nil {
			return v, err
		}
		pause := 100 * time.Millisecond
		if policy == "jitter" {
			pause = time.Duration(500+rand.IntN(1000)) * time.Millisecond
		}
		select {
		case <-ctx.Done():
			return v, err
		case <-time.After(pause):
		}
	}
}

func coldStart(ctx context.Context, url string, src net.IP, head int64, policy string, s *startStats) error {
	c := scaleClient(src, false)
	defer c.CloseIdleConnections()
	b, err := snapstart.NewHTTPBlocks(url, c, 30*time.Second, 8<<20)
	if err != nil {
		return err
	}
	type file struct {
		data []byte
		h    uint64
	}
	f, err := retried(ctx, policy, s, func() (file, error) {
		d, h, err := snapstart.Download(ctx, b, uint64(head)+1, 1<<30)
		return file{d, h}, err
	})
	if err != nil {
		return err
	}
	s.bytes.Add(int64(len(f.data)))
	s.downloads.Add(1)
	if _, err := retried(ctx, policy, s, func() (int, error) {
		_, _, err := snapstart.Headers(ctx, b, int64(f.h))
		return 0, err
	}); err != nil {
		return err
	}
	for from := int64(f.h) + 1; from < head; {
		p, err := retried(ctx, policy, s, func() (snapstart.Page, error) { return b.Through(ctx, from, head) })
		if err != nil {
			return err
		}
		from = p.Last
	}
	return nil
}

func slowReader(ctx context.Context, url string, src net.IP, head int64, conns int, held, refused *atomic.Int64) {
	c := scaleClient(src, true)
	defer c.CloseIdleConnections()
	q := codec.AppendArray(nil, 3)
	q = codec.AppendUint(codec.AppendUint(codec.AppendUint(q, uint64(head)+1), 0), 0)
	var wg sync.WaitGroup
	for range conns {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				req, _ := http.NewRequestWithContext(ctx, http.MethodPost, url+"/snapshot", bytes.NewReader(q))
				res, err := c.Do(req)
				if err != nil {
					time.Sleep(100 * time.Millisecond)
					continue
				}
				if res.StatusCode != http.StatusOK {
					refused.Add(1)
					res.Body.Close()
					time.Sleep(100 * time.Millisecond)
					continue
				}
				held.Add(1)
				<-ctx.Done()
				res.Body.Close()
			}
		}()
	}
	wg.Wait()
}

func source(t *testing.T, group, i int) net.IP {
	if os.Getenv("SCALE_ANCHOR_NETNS") != "" {
		if i > 253 {
			t.Fatalf("the netns stand has 254 addresses per group, not %d", i+1)
		}
		return net.IPv4(10, 9, byte(group), byte(1+i))
	}
	return net.IPv4(127, byte(group), byte(i/250), byte(1+i%250))
}

func (a *scaleAnchor) coldStarts(clients int, same bool, slow int, policy string, limit time.Duration) {
	t := a.t
	head := a.height()
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	slowCtx, stopSlow := context.WithCancel(ctx)
	var held, refused atomic.Int64
	var sw sync.WaitGroup
	for i := range slow {
		src := source(t, 9, i)
		sw.Add(1)
		go func() { defer sw.Done(); slowReader(slowCtx, a.url, src, head, 4, &held, &refused) }()
	}
	if slow > 0 {
		time.Sleep(2 * time.Second)
	}
	s := &startStats{}
	start := time.Now()
	var wg sync.WaitGroup
	for i := range clients {
		src := source(t, 2, i)
		if same {
			src = source(t, 2, 0)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := coldStart(ctx, a.url, src, head, policy, s)
			s.mu.Lock()
			defer s.mu.Unlock()
			if err != nil {
				s.failed++
				return
			}
			s.done = append(s.done, time.Since(start))
		}()
	}
	wg.Wait()
	stopSlow()
	sw.Wait()
	where := fmt.Sprintf("%d sources", clients)
	if same {
		where = "one source"
	}
	if p := s.firstOther.Load(); p != nil {
		t.Logf("the first other failure: %s", *p)
	}
	t.Logf("cold start (download, no check) at height %d: %d clients from %s, %d slow sources (held %d answers, refused %d), retry %s: started %d, failed %d; over all clients p50 %s p95 %s max %s; tries %d, 429 %d, closed %d, below the base %d, other %d; snapshot bytes per download %d",
		head, clients, where, slow, held.Load(), refused.Load(), policy, len(s.done), s.failed, percentile(s.done, s.failed, 50), percentile(s.done, s.failed, 95),
		percentile(s.done, s.failed, 100), s.tries.Load(), s.busy.Load(), s.closed.Load(), s.below.Load(), s.other.Load(), s.bytes.Load()/max(1, s.downloads.Load()))
}

func TestScaleStand(t *testing.T) {
	bin := os.Getenv("WRIT_ANCHOR_BIN")
	if bin == "" {
		t.Skip("WRIT_ANCHOR_BIN is not set")
	}
	a := startScaleAnchor(t, bin)
	a.bulk(scaleInt(t, "SCALE_ADMINS", 1000), scaleInt(t, "SCALE_NODES", 10), max(1, scaleInt(t, "SCALE_SENDERS", 16)))
	time.Sleep(3 * time.Second)
	limit := time.Duration(scaleInt(t, "SCALE_START_LIMIT", 120)) * time.Second
	for i, cell := range strings.Split(scaleStr("SCALE_CELLS", "1,0,0,none;200,0,0,none;200,0,0,jitter;200,1,0,jitter;200,0,16,jitter;200,1,16,jitter"), ";") {
		f := strings.Split(cell, ",")
		if len(f) != 4 || (f[1] != "0" && f[1] != "1") || (f[3] != "none" && f[3] != "jitter" && f[3] != "fixed") {
			t.Fatalf("SCALE_CELLS: %q is not clients,sameSource(0|1),slow,none|jitter|fixed", cell)
		}
		n, err1 := strconv.Atoi(f[0])
		slow, err2 := strconv.Atoi(f[2])
		if err1 != nil || err2 != nil || n < 1 || slow < 0 {
			t.Fatalf("SCALE_CELLS: %q", cell)
		}
		if i > 0 {
			time.Sleep(6 * time.Second)
		}
		a.coldStarts(n, f[1] == "1", slow, f[3], limit)
	}
}

//go:build scale && linux

package anchor

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/codec"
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
	*standAnchor
	t           *testing.T
	rootCounter uint64
}

func startScaleAnchor(t *testing.T, bin string) *scaleAnchor {
	o := standOptions{root: "scale root", host: scaleStr("SCALE_HOST", "127.0.0.1"), netns: os.Getenv("SCALE_ANCHOR_NETNS"), tune: func(nc *NodeConfig) {
		nc.App.SnapshotOps, nc.App.SnapshotSeconds, nc.App.SnapshotMinSeconds = scaleInt(t, "SCALE_SNAPSHOT_OPS", 5000), 86400, 1
		nc.Blocks.SourceRequests = scaleInt(t, "SCALE_PER_SOURCE", nc.Blocks.SourceRequests)
		if v := scaleInt(t, "SCALE_LIGHT_KIB", 0); v > 0 {
			nc.Blocks.LightBytes = v << 10
		}
		nc.ServiceSourceConns = scaleInt(t, "SCALE_SOURCE_CONNS", nc.ServiceSourceConns)
		nc.RPCSourceRequests = scaleInt(t, "SCALE_RPC_PER_SOURCE", nc.RPCSourceRequests)
		nc.ServiceMaxConns = scaleInt(t, "SCALE_MAX_CONNS", nc.ServiceMaxConns)
		nc.RPCMaxRequests = scaleInt(t, "SCALE_RPC_MAX", nc.RPCMaxRequests)
		nc.RPCBurstRequests = scaleInt(t, "SCALE_RPC_BURST", max(nc.RPCBurstRequests, nc.RPCSourceRequests))
		nc.RPCSharedRequests = scaleInt(t, "SCALE_RPC_SHARED", nc.RPCSharedRequests)
		nc.MaxRPCBody = int64(scaleInt(t, "SCALE_MAX_RPC_BODY", int(nc.MaxRPCBody)))
		if err := nc.Validate(); err != nil {
			t.Fatalf("the stand's node.json: %v", err)
		}
	}}
	if os.Getenv("SCALE_GCTRACE") != "" {
		o.env = []string{"GODEBUG=gctrace=1"}
	}
	s := startStand(t, bin, o)
	nc := s.conf
	t.Logf("anchor: per source %d, light %d, source conns %d, rpc per source %d, burst %d, shared %d, max conns %d, rpc requests %d, max rpc body %d", nc.Blocks.SourceRequests, nc.Blocks.LightBytes, nc.ServiceSourceConns, nc.RPCSourceRequests, nc.RPCBurstRequests, nc.RPCSharedRequests, nc.ServiceMaxConns, nc.RPCMaxRequests, nc.MaxRPCBody)
	return &scaleAnchor{standAnchor: s, t: t}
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
	stall := time.Duration(scaleInt(a.t, "SCALE_STALL_SECONDS", 120)) * time.Second
	moved, included := time.Now(), s.txs
	next := from + 1
	for want := int(s.sent.Load()); s.txs < want; {
		if time.Now().After(deadline) {
			a.t.Fatalf("only %d of %d operations included in %v", s.txs, want, limit)
		}
		if s.txs > included {
			moved, included = time.Now(), s.txs
		} else if time.Since(moved) > stall {
			a.t.Fatalf("no operation included for %v: %d of %d", stall, s.txs, want)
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
	caps := enrollCaps(t)
	keys := make([]sig.PrivateKey, admins)
	grants := make([][]byte, admins)
	for i := range admins {
		keys[i] = adminKey(t, uint64(i))
		grants[i] = adminGrant(a.w, &keys[i], uint64(i+1), fmt.Sprintf("admin%d", i), caps, uint32(nodes), uint32(2*nodes+4))
	}
	enrolls := make([][][]byte, admins)
	for i := range admins {
		for j := range nodes {
			enrolls[i] = append(enrolls[i], nodeEnroll(t, a.w, &keys[i], uint64(i+1), uint64(j+1), fmt.Sprintf("n%d-%d", i, j), op.Paths{}))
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
	a.rootCounter = uint64(admins)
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
	return scaleClientConns(src, slow, 4)
}

func scaleClientConns(src net.IP, slow bool, conns int) *http.Client {
	d := &net.Dialer{LocalAddr: &net.TCPAddr{IP: src}, Timeout: 10 * time.Second}
	if slow {
		d.Control = smallReceive
	}
	return anchortls.NewClient(&tls.Config{InsecureSkipVerify: true}, anchortls.Options{Dial: d.DialContext, IdleConns: 1, MaxConns: conns})
}

type startStats struct {
	mu                         sync.Mutex
	done, download             []time.Duration
	failed                     int
	busy, closed, other, below atomic.Int64
	tries, downloads           atomic.Int64
	pages, cut                 atomic.Int64
	firstOther                 atomic.Pointer[string]
	snapshots                  map[snapshotKey]*fetched
	bytes                      atomic.Int64
}

func (s *startStats) add(list *[]time.Duration, d time.Duration) {
	s.mu.Lock()
	*list = append(*list, d)
	s.mu.Unlock()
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

type coldTarget struct {
	url    string
	head   int64
	origin [sha256.Size]byte
}

type snapshotKey struct {
	sum [sha256.Size]byte
	h   uint64
}

type fetched struct {
	data     []byte
	h        uint64
	at, next *snapstart.Delivered
	clients  int
}

func (s *startStats) keep(data []byte, h uint64, at, next *snapstart.Delivered) {
	k := snapshotKey{sha256.Sum256(data), h}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.snapshots == nil {
		s.snapshots = map[snapshotKey]*fetched{}
	}
	if f, ok := s.snapshots[k]; ok {
		f.clients++
		return
	}
	s.snapshots[k] = &fetched{data: data, h: h, at: at, next: next, clients: 1}
}

func coldStart(ctx context.Context, c coldTarget, src net.IP, policy string, s *startStats) (time.Duration, error) {
	start := time.Now()
	cl := scaleClient(src, false)
	defer cl.CloseIdleConnections()
	b, err := snapstart.NewHTTPBlocks(c.url, cl, 30*time.Second, 8<<20)
	if err != nil {
		return 0, err
	}
	type file struct {
		data []byte
		h    uint64
	}
	f, err := retried(ctx, policy, s, func() (file, error) {
		d, h, err := snapstart.Download(ctx, b, uint64(c.head)+1, 1<<30)
		return file{d, h}, err
	})
	if err != nil {
		return 0, err
	}
	s.add(&s.download, time.Since(start))
	s.bytes.Add(int64(len(f.data)))
	s.downloads.Add(1)
	type heads struct{ at, next *snapstart.Delivered }
	hs, err := retried(ctx, policy, s, func() (heads, error) {
		at, next, err := snapstart.Headers(ctx, b, int64(f.h))
		return heads{at, next}, err
	})
	if err != nil {
		return 0, err
	}
	for from := int64(f.h) + 1; from < c.head; {
		p, err := retried(ctx, policy, s, func() (snapstart.Page, error) { return b.Through(ctx, from, c.head) })
		if err != nil {
			return 0, err
		}
		s.pages.Add(1)
		if p.Last < c.head {
			s.cut.Add(1)
		}
		from = p.Last
	}
	network := time.Since(start)
	s.keep(f.data, f.h, hs.at, hs.next)
	return network, nil
}

func (s *startStats) checkSnapshots(t *testing.T, origin [sha256.Size]byte, repeat int) string {
	if len(s.snapshots) == 0 {
		return "no snapshot to check"
	}
	var b strings.Builder
	for _, f := range s.snapshots {
		var took []time.Duration
		var err error
		for range repeat {
			start := time.Now()
			if _, err = snapstart.Check(f.data, f.h, f.at, f.next, origin, []byte(chainID), 1); err != nil {
				break
			}
			took = append(took, time.Since(start))
		}
		fmt.Fprintf(&b, "snapshot at %d (%d bytes, %d clients): ", f.h, len(f.data), f.clients)
		if err != nil {
			fmt.Fprintf(&b, "check FAILED: %v; ", err)
			t.Errorf("the anchor's snapshot at %d fails the client check: %v", f.h, err)
			continue
		}
		fmt.Fprintf(&b, "check one thread p50 %s max %s over %d runs; ", percentile(took, 0, 50), percentile(took, 0, 100), len(took))
	}
	return strings.TrimSuffix(b.String(), "; ")
}

type cpuSampler struct {
	stop       chan struct{}
	done       chan struct{}
	top        float64
	n          int
	start, end int64
	took       time.Duration
}

func (a *scaleAnchor) sampleCPU() *cpuSampler {
	pid := a.anchorPID()
	c := &cpuSampler{stop: make(chan struct{}), done: make(chan struct{}), start: cpuTicks(pid)}
	begin := time.Now()
	go func() {
		defer close(c.done)
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		prev, at := c.start, time.Now()
		for {
			select {
			case <-c.stop:
				c.end, c.took = cpuTicks(pid), time.Since(begin)
				return
			case now := <-tick.C:
				cur := cpuTicks(pid)
				pct := float64(cur-prev) / 100 / now.Sub(at).Seconds() * 100
				c.n, c.top = c.n+1, max(c.top, pct)
				prev, at = cur, now
			}
		}
	}()
	return c
}

func (c *cpuSampler) finish() string {
	close(c.stop)
	<-c.done
	if c.start < 0 || c.end < 0 {
		return "anchor CPU unknown (no /proc entry)"
	}
	top := "-"
	if c.n > 0 {
		top = fmt.Sprintf("%.0f%%", c.top)
	}
	return fmt.Sprintf("anchor CPU %.0f%% of one core over %v, per second max %s (%d samples)",
		float64(c.end-c.start)/100/c.took.Seconds()*100, c.took.Round(100*time.Millisecond), top, c.n)
}

func slowReader(ctx context.Context, url string, src net.IP, head int64, conns int, held, refused *atomic.Int64) {
	c := scaleClientConns(src, true, conns)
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
	slowConns := scaleInt(t, "SCALE_SLOW_CONNS", 4)
	for i := range slow {
		src := source(t, 9, i)
		sw.Add(1)
		go func() { defer sw.Done(); slowReader(slowCtx, a.url, src, head, slowConns, &held, &refused) }()
	}
	if slow > 0 {
		time.Sleep(time.Duration(scaleInt(t, "SCALE_SLOW_WARMUP", 2)) * time.Second)
		t.Logf("slow sources: %d × %d connections, %d answers held and %d refused when the clients start", slow, slowConns, held.Load(), refused.Load())
	}
	s := &startStats{}
	target := coldTarget{url: a.url, head: head, origin: a.origin}
	cpu := a.sampleCPU()
	var wg sync.WaitGroup
	for i := range clients {
		src := source(t, 2, i)
		if same {
			src = source(t, 2, 0)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			network, err := coldStart(ctx, target, src, policy, s)
			s.mu.Lock()
			defer s.mu.Unlock()
			if err != nil {
				s.failed++
				return
			}
			s.done = append(s.done, network)
		}()
	}
	wg.Wait()
	usage := cpu.finish()
	stopSlow()
	sw.Wait()
	checked := s.checkSnapshots(t, a.origin, max(1, scaleInt(t, "SCALE_CHECK_RUNS", 3)))
	where := fmt.Sprintf("%d sources", clients)
	if same {
		where = "one source"
	}
	if p := s.firstOther.Load(); p != nil {
		t.Logf("the first other failure: %s", *p)
	}
	t.Logf("cold start at height %d: %d clients from %s, %d slow sources (held %d answers, refused %d), retry %s: reached the head %d, failed %d; from the start to the head, without the check, p50 %s p95 %s max %s; snapshot download p50 %s p95 %s max %s; tries %d, 429 %d, closed %d, below the base %d, other %d; block pages %d, cut short of the head %d; snapshot bytes per download %d; %s until the last client reached the head; after the cell, apart from it: %s",
		head, clients, where, slow, held.Load(), refused.Load(), policy, len(s.done), s.failed, percentile(s.done, s.failed, 50), percentile(s.done, s.failed, 95),
		percentile(s.done, s.failed, 100), percentile(s.download, 0, 50), percentile(s.download, 0, 95), percentile(s.download, 0, 100),
		s.tries.Load(), s.busy.Load(), s.closed.Load(), s.below.Load(), s.other.Load(), s.pages.Load(), s.cut.Load(), s.bytes.Load()/max(1, s.downloads.Load()), usage, checked)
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

func memSource(base, n int) net.IP {
	return net.IPv4(10, 9, byte(base+n/254), byte(1+n%254))
}

func procLines(path string) []string {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	return strings.Split(string(b), "\n")
}

func procKiB(pid int, key string) int64 {
	for _, l := range procLines(fmt.Sprintf("/proc/%d/status", pid)) {
		if v, ok := strings.CutPrefix(l, key+":"); ok {
			f := strings.Fields(v)
			if len(f) > 0 {
				n, _ := strconv.ParseInt(f[0], 10, 64)
				return n
			}
		}
	}
	return -1
}

func sockKiB(pid int) int64 {
	for _, l := range procLines(fmt.Sprintf("/proc/%d/net/sockstat", pid)) {
		f := strings.Fields(l)
		if len(f) == 0 || f[0] != "TCP:" {
			continue
		}
		for i := 1; i+1 < len(f); i++ {
			if f[i] == "mem" {
				n, _ := strconv.ParseInt(f[i+1], 10, 64)
				return n * int64(os.Getpagesize()) >> 10
			}
		}
	}
	return -1
}

func cpuTicks(pid int) int64 {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return -1
	}
	s := string(b)
	f := strings.Fields(s[strings.LastIndexByte(s, ')')+1:])
	if len(f) < 13 {
		return -1
	}
	u, _ := strconv.ParseInt(f[11], 10, 64)
	k, _ := strconv.ParseInt(f[12], 10, 64)
	return u + k
}

func (a *scaleAnchor) anchorPID() int {
	if b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/comm", a.pid)); strings.TrimSpace(string(b)) != "ip" {
		return a.pid
	}
	ds, _ := os.ReadDir("/proc")
	for _, d := range ds {
		pid, err := strconv.Atoi(d.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if err != nil {
			continue
		}
		s := string(b)
		f := strings.Fields(s[strings.LastIndexByte(s, ')')+1:])
		if len(f) > 1 && f[1] == strconv.Itoa(a.pid) {
			return pid
		}
	}
	return a.pid
}

type memProbe struct {
	pid             int
	log             string
	from            int64
	cpu0            int64
	start           time.Time
	stop, done      chan struct{}
	rss, anon, sock atomic.Int64
	threads         atomic.Int64
	lastGC          string
}

func gaugeMax(m *atomic.Int64, v int64) {
	for {
		c := m.Load()
		if v <= c || m.CompareAndSwap(c, v) {
			return
		}
	}
}

func (a *scaleAnchor) probe() *memProbe {
	pid := a.anchorPID()
	before := procKiB(pid, "VmHWM")
	if err := os.WriteFile(fmt.Sprintf("/proc/%d/clear_refs", pid), []byte("5"), 0); err != nil {
		a.t.Fatalf("clear_refs: %v", err)
	}
	fi, _ := os.Stat(a.log)
	p := &memProbe{pid: pid, log: a.log, from: fi.Size(), cpu0: cpuTicks(pid), start: time.Now(), stop: make(chan struct{}), done: make(chan struct{})}
	if b, err := os.ReadFile(a.log); err == nil {
		lines := strings.Split(string(b[:min(int64(len(b)), p.from)]), "\n")
		for i := len(lines) - 1; i >= 0; i-- {
			if strings.HasPrefix(lines[i], "gc ") {
				p.lastGC = lines[i]
				break
			}
		}
	}
	a.t.Logf("probe: anchor pid %d, VmHWM %d KiB before the reset, %d KiB after (VmRSS %d KiB)", pid, before, procKiB(pid, "VmHWM"), procKiB(pid, "VmRSS"))
	go func() {
		defer close(p.done)
		t := time.NewTicker(250 * time.Millisecond)
		defer t.Stop()
		for {
			gaugeMax(&p.rss, procKiB(pid, "VmRSS"))
			gaugeMax(&p.anon, procKiB(pid, "RssAnon"))
			gaugeMax(&p.sock, sockKiB(pid))
			gaugeMax(&p.threads, procKiB(pid, "Threads"))
			select {
			case <-p.stop:
				return
			case <-t.C:
			}
		}
	}()
	return p
}

func (p *memProbe) finish() string {
	close(p.stop)
	<-p.done
	took := time.Since(p.start)
	hwm := procKiB(p.pid, "VmHWM")
	cpu := float64(cpuTicks(p.pid)-p.cpu0) / 100 / took.Seconds() * 100
	var gcs, peakHeap, peakLive, peakGoal int64
	if f, err := os.Open(p.log); err == nil {
		f.Seek(p.from, io.SeekStart)
		b, _ := io.ReadAll(f)
		f.Close()
		for _, l := range strings.Split(string(b), "\n") {
			if !strings.HasPrefix(l, "gc ") {
				continue
			}
			i := strings.Index(l, " MB, ")
			if i < 0 {
				continue
			}
			head := l[:i]
			parts := strings.Split(head[strings.LastIndexByte(head, ' ')+1:], "->")
			if len(parts) != 3 {
				continue
			}
			gcs++
			x, _ := strconv.ParseInt(parts[0], 10, 64)
			y, _ := strconv.ParseInt(parts[1], 10, 64)
			z, _ := strconv.ParseInt(parts[2], 10, 64)
			peakHeap, peakLive = max(peakHeap, x, y), max(peakLive, z)
			if g := strings.Fields(l[i+5:]); len(g) > 0 {
				n, _ := strconv.ParseInt(g[0], 10, 64)
				peakGoal = max(peakGoal, n)
			}
		}
	}
	if gcs == 0 {
		return fmt.Sprintf("anchor memory over %v: VmHWM %d MiB, sampled VmRSS max %d MiB, RssAnon max %d MiB, TCP socket memory of the anchor netns max %d MiB, threads max %d, CPU %.0f%% of one core; no GC in the window, the last before it: %s",
			took.Round(time.Second), hwm>>10, p.rss.Load()>>10, p.anon.Load()>>10, p.sock.Load()>>10, p.threads.Load(), cpu, p.lastGC)
	}
	return fmt.Sprintf("anchor memory over %v: VmHWM %d MiB, sampled VmRSS max %d MiB, RssAnon max %d MiB, TCP socket memory of the anchor netns max %d MiB, threads max %d, CPU %.0f%% of one core; Go heap (gctrace, %d GCs): heap at GC max %d MiB, live after GC max %d MiB, goal max %d MiB",
		took.Round(time.Second), hwm>>10, p.rss.Load()>>10, p.anon.Load()>>10, p.sock.Load()>>10, p.threads.Load(), cpu, gcs, peakHeap, peakLive, peakGoal)
}

type sendStats struct {
	conns, refused, expired, closed, failed, other atomic.Int64
	held, heldMax, waiting, waitingMax             atomic.Int64
}

func slowSender(ctx context.Context, addr string, src net.IP, size int, fill bool, s *sendStats) {
	head := fmt.Appendf(nil, "POST / HTTP/1.1\r\nHost: anchor\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n", size)
	for ctx.Err() == nil {
		d := &net.Dialer{LocalAddr: &net.TCPAddr{IP: src}, Timeout: 10 * time.Second}
		c, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			s.failed.Add(1)
			sleepCtx(ctx, time.Second)
			continue
		}
		tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true})
		hctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err = tc.HandshakeContext(hctx)
		cancel()
		if err == nil {
			_, err = tc.Write(head)
		}
		if err != nil {
			s.closed.Add(1)
			c.Close()
			sleepCtx(ctx, time.Second)
			continue
		}
		s.conns.Add(1)
		gaugeMax(&s.heldMax, s.held.Add(1))
		status := make(chan int, 1)
		go func() {
			r, err := http.ReadResponse(bufio.NewReader(tc), nil)
			if err != nil {
				status <- -1
				return
			}
			r.Body.Close()
			status <- r.StatusCode
		}()
		sent, open, waited := 0, true, false
		if fill {
			select {
			case code := <-status:
				status <- code
			case <-time.After(300 * time.Millisecond):
				if size > 64 {
					if _, err := tc.Write(bytes.Repeat([]byte(" "), size-64)); err == nil {
						sent = size - 64
					}
				}
			}
		}
		tick := time.NewTicker(time.Second)
		for open {
			select {
			case <-ctx.Done():
				open = false
			case code := <-status:
				switch code {
				case http.StatusTooManyRequests:
					s.refused.Add(1)
				case http.StatusBadRequest:
					s.expired.Add(1)
				case -1:
					s.closed.Add(1)
				default:
					s.other.Add(1)
				}
				open = false
			case <-tick.C:
				if (sent >= 8 || fill) && !waited {
					waited = true
					gaugeMax(&s.waitingMax, s.waiting.Add(1))
				}
				if sent+4 > size {
					continue
				}
				if _, err := tc.Write([]byte("    ")); err != nil {
					s.closed.Add(1)
					open = false
				}
				sent += 4
			}
		}
		tick.Stop()
		if waited {
			s.waiting.Add(-1)
		}
		s.held.Add(-1)
		c.Close()
		sleepCtx(ctx, time.Second)
	}
}

func sleepCtx(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

type readStats struct {
	held, heldMax, answers, refused, failed atomic.Int64
}

func slowBlocksReader(ctx context.Context, url string, q []byte, src net.IP, conns int, s *readStats) {
	c := scaleClientConns(src, true, conns)
	defer c.CloseIdleConnections()
	var wg sync.WaitGroup
	for range conns {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				req, _ := http.NewRequestWithContext(ctx, http.MethodPost, url+"/blocks", bytes.NewReader(q))
				res, err := c.Do(req)
				if err != nil {
					s.failed.Add(1)
					sleepCtx(ctx, 100*time.Millisecond)
					continue
				}
				if res.StatusCode != http.StatusOK {
					s.refused.Add(1)
					res.Body.Close()
					sleepCtx(ctx, 100*time.Millisecond)
					continue
				}
				s.answers.Add(1)
				gaugeMax(&s.heldMax, s.held.Add(1))
				sleepCtx(ctx, 35*time.Second)
				s.held.Add(-1)
				res.Body.Close()
			}
		}()
	}
	wg.Wait()
}

type commitStats struct {
	committed, busy, subs, timeout, checkFail, other atomic.Int64
	firstOther, firstCheck                           atomic.Pointer[string]
}

func commitOne(ctx context.Context, url string, src net.IP, tx []byte, s *commitStats) {
	c := anchortls.WithTimeout(scaleClient(src, false), 60*time.Second)
	defer c.CloseIdleConnections()
	body := fmt.Appendf(nil, `{"jsonrpc":"2.0","id":1,"method":"broadcast_tx_commit","params":{"tx":"%s"}}`, base64.StdEncoding.EncodeToString(tx))
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, url+"/", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	res, err := c.Do(req)
	note := func(m string) {
		s.other.Add(1)
		s.firstOther.CompareAndSwap(nil, &m)
	}
	if err != nil {
		note(err.Error())
		return
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode == http.StatusTooManyRequests {
		s.busy.Add(1)
		return
	}
	var r struct {
		Result *struct {
			CheckTx struct {
				Code uint32 `json:"code"`
				Log  string `json:"log"`
			} `json:"check_tx"`
			TxResult struct {
				Code uint32 `json:"code"`
			} `json:"tx_result"`
			Height string `json:"height"`
		} `json:"result"`
		Error *struct {
			Message string `json:"message"`
			Data    string `json:"data"`
		} `json:"error"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		note(fmt.Sprintf("%d %.200s", res.StatusCode, b))
		return
	}
	switch {
	case r.Error != nil && strings.Contains(r.Error.Data, "max_subscription_clients"):
		s.subs.Add(1)
	case r.Error != nil && strings.Contains(r.Error.Data, "timed out"):
		s.timeout.Add(1)
	case r.Error != nil:
		note(r.Error.Message + ": " + r.Error.Data)
	case r.Result == nil:
		note(fmt.Sprintf("%.200s", b))
	case r.Result.CheckTx.Code != 0:
		s.checkFail.Add(1)
		m := r.Result.CheckTx.Log
		s.firstCheck.CompareAndSwap(nil, &m)
	case r.Result.TxResult.Code == 0 && r.Result.Height != "0":
		s.committed.Add(1)
	default:
		note(fmt.Sprintf("%.200s", b))
	}
}

func (a *scaleAnchor) bigEnrolls(n int) [][]byte {
	t := a.t
	caps := enrollCaps(t)
	lim := params.Default().Limits
	items := make([]op.Path, lim.MaxList)
	for i := range items {
		labels := []string{"t1"}
		for d := 1; d < lim.MaxPathDepth; d++ {
			l := fmt.Sprintf("l%d-%d-", i, d)
			labels = append(labels, l+strings.Repeat("a", codec.MaxLabelSize-len(l)))
		}
		items[i] = mustPath(t, labels...)
	}
	tags, err := op.NewPaths(items...)
	if err != nil {
		t.Fatal(err)
	}
	gs := &bulkStats{}
	from := a.height()
	keys := make([]sig.PrivateKey, n)
	first := a.rootCounter + 1
	for i := range n {
		a.rootCounter++
		keys[i] = key(t, fmt.Sprintf("scale big admin %d", a.rootCounter))
		if err := a.send(adminGrant(a.w, &keys[i], a.rootCounter, fmt.Sprintf("big%d", a.rootCounter), caps, 1, 300), gs); err != nil {
			t.Fatal(err)
		}
	}
	a.waitIncluded(from, gs, 5*time.Minute)
	txs := make([][]byte, n)
	for i := range n {
		era := first + uint64(i)
		txs[i] = nodeEnroll(t, a.w, &keys[i], era, 1, fmt.Sprintf("big%d", era-1), tags)
	}
	t.Logf("big enrolls: %d grants included, each enroll %d bytes (%d in base64)", n, len(txs[0]), base64.StdEncoding.EncodedLen(len(txs[0])))
	return txs
}

func (a *scaleAnchor) drainMempool(limit time.Duration) {
	deadline := time.Now().Add(limit)
	for {
		ctx, cancel := rpcCtx()
		r, err := a.cl.NumUnconfirmedTxs(ctx)
		cancel()
		if err == nil && r.Total == 0 {
			return
		}
		if time.Now().After(deadline) {
			a.t.Logf("the mempool still holds %v transactions after %v", r, limit)
			return
		}
		time.Sleep(time.Second)
	}
}

func (a *scaleAnchor) lightQuery() []byte {
	t := a.t
	top := a.height()
	type blk struct {
		h    int64
		size int
	}
	var bs []blk
	for from := int64(1); from <= top; from += 20 {
		ctx, cancel := rpcCtx()
		info, err := a.cl.BlockchainInfo(ctx, from, min(from+19, top))
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range info.BlockMetas {
			if m.NumTxs > 0 {
				bs = append(bs, blk{m.Header.Height, m.BlockSize})
			}
		}
	}
	slices.SortFunc(bs, func(x, y blk) int { return int(x.h - y.h) })
	budget := a.conf.Blocks.LightBytes - 16<<10
	best, bi, bj := 0, 0, 0
	for i := range bs {
		sum := 0
		for j := i; j < len(bs) && sum+bs[j].size <= budget; j++ {
			sum += bs[j].size
			if sum > best {
				best, bi, bj = sum, i, j
			}
		}
	}
	if best == 0 {
		t.Fatal("no block fits a light answer")
	}
	q := codec.AppendArray(nil, 3)
	q = codec.AppendBool(codec.AppendUint(codec.AppendUint(q, uint64(bs[bi].h-1)), uint64(bs[bj].h)), false)
	c := scaleClient(memSource(60, 0), false)
	defer c.CloseIdleConnections()
	res, err := c.Post(a.url+"/blocks", "application/cbor", bytes.NewReader(q))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("the light query: %d %s", res.StatusCode, b)
	}
	t.Logf("light answer: blocks %d..%d (%d blocks, %d bytes of blocks), answer %d bytes", bs[bi].h, bs[bj].h, bj-bi+1, best, len(b))
	return q
}

type memLoad struct {
	senders, senderBytes, commits, readers int
}

func (a *scaleAnchor) memCell(name string, l memLoad, window time.Duration) {
	t := a.t
	var q []byte
	if l.readers > 0 {
		q = a.lightQuery()
	}
	var txs [][]byte
	if l.commits > 0 {
		txs = a.bigEnrolls(l.commits)
	}
	if l.senderBytes == 0 {
		l.senderBytes = int(a.conf.MaxRPCBody)
	}
	time.Sleep(3 * time.Second)
	p := a.probe()
	ctx, cancel := context.WithTimeout(context.Background(), window)
	defer cancel()
	addr := strings.TrimPrefix(a.url, "https://")
	var wg sync.WaitGroup
	ss, rs, cs := &sendStats{}, &readStats{}, &commitStats{}
	perSend := scaleInt(t, "SCALE_SEND_PER_SOURCE", a.conf.ServiceSourceConns)
	fill := os.Getenv("SCALE_SEND_FILL") != ""
	for i := range l.senders {
		src := memSource(10, i/perSend)
		wg.Add(1)
		go func() { defer wg.Done(); slowSender(ctx, addr, src, l.senderBytes, fill, ss) }()
	}
	perRead := scaleInt(t, "SCALE_READ_PER_SOURCE", a.conf.RPCSourceRequests)
	for i := 0; i < l.readers; i += perRead {
		src := memSource(30, i/perRead)
		wg.Add(1)
		go func() { defer wg.Done(); slowBlocksReader(ctx, a.url, q, src, min(perRead, l.readers-i), rs) }()
	}
	if l.commits > 0 {
		if l.senders+l.readers > 0 {
			sleepCtx(ctx, 10*time.Second)
		}
		for i, tx := range txs {
			src := memSource(50, i/a.conf.RPCSourceRequests)
			wg.Add(1)
			go func() { defer wg.Done(); commitOne(ctx, a.url, src, tx, cs) }()
		}
	}
	<-ctx.Done()
	if l.commits > 0 {
		a.drainMempool(5 * time.Minute)
	}
	mem := p.finish()
	wg.Wait()
	t.Logf("cell %s: max conns %d, per source %d, rpc requests %d/%d per source, max rpc body %d", name, a.conf.ServiceMaxConns, a.conf.ServiceSourceConns, a.conf.RPCMaxRequests, a.conf.RPCSourceRequests, a.conf.MaxRPCBody)
	if l.senders > 0 {
		t.Logf("cell %s: %d slow senders (%d per source, Content-Length %d, all but 64 bytes at once %v, then 4 B/s): connections opened %d, open at once max %d, sending 3 s or longer without an answer at once max %d, 429 %d, 400 (body deadline) %d, closed by the anchor %d, dial failed %d, other %d",
			name, l.senders, perSend, l.senderBytes, fill, ss.conns.Load(), ss.heldMax.Load(), ss.waitingMax.Load(), ss.refused.Load(), ss.expired.Load(), ss.closed.Load(), ss.failed.Load(), ss.other.Load())
	}
	if l.readers > 0 {
		t.Logf("cell %s: %d slow /blocks readers (%d per source): answers held at once max %d, answers %d, 429 or other status %d, failed %d",
			name, l.readers, perRead, rs.heldMax.Load(), rs.answers.Load(), rs.refused.Load(), rs.failed.Load())
	}
	if l.commits > 0 {
		if p := cs.firstCheck.Load(); p != nil {
			t.Logf("cell %s: the first CheckTx refusal: %.300s", name, *p)
		}
		if p := cs.firstOther.Load(); p != nil {
			t.Logf("cell %s: the first other commit failure: %.300s", name, *p)
		}
		t.Logf("cell %s: %d broadcast_tx_commit: committed %d, 429 %d, max_subscription_clients %d, timed out %d, CheckTx refused %d, other %d",
			name, l.commits, cs.committed.Load(), cs.busy.Load(), cs.subs.Load(), cs.timeout.Load(), cs.checkFail.Load(), cs.other.Load())
	}
	t.Logf("cell %s: %s", name, mem)
}

func TestScaleMemory(t *testing.T) {
	bin := os.Getenv("WRIT_ANCHOR_BIN")
	if bin == "" || os.Getenv("SCALE_ANCHOR_NETNS") == "" {
		t.Skip("WRIT_ANCHOR_BIN and SCALE_ANCHOR_NETNS are not set")
	}
	a := startScaleAnchor(t, bin)
	a.bulk(scaleInt(t, "SCALE_ADMINS", 480), scaleInt(t, "SCALE_NODES", 21), max(1, scaleInt(t, "SCALE_SENDERS", 16)))
	window := time.Duration(scaleInt(t, "SCALE_CELL_SECONDS", 60)) * time.Second
	for _, cell := range strings.Split(scaleStr("SCALE_MEM_CELLS", "idle"), ";") {
		f := strings.Split(cell, ":")
		num := func(i int) int {
			if i >= len(f) {
				return 0
			}
			n, err := strconv.Atoi(f[i])
			if err != nil || n < 0 {
				t.Fatalf("SCALE_MEM_CELLS: %q", cell)
			}
			return n
		}
		time.Sleep(5 * time.Second)
		switch f[0] {
		case "idle":
			a.memCell(cell, memLoad{}, window)
		case "send":
			a.memCell(cell, memLoad{senders: num(1), senderBytes: num(2)}, window)
		case "commit":
			a.memCell(cell, memLoad{commits: num(1)}, window)
		case "read":
			a.memCell(cell, memLoad{readers: num(1)}, window)
		case "combo":
			a.memCell(cell, memLoad{senders: num(1), senderBytes: num(2), commits: num(3), readers: num(4)}, window)
		default:
			t.Fatalf("SCALE_MEM_CELLS: %q is not idle, send:N:BYTES, commit:N, read:N or combo:SENDERS:BYTES:COMMITS:READERS", cell)
		}
	}
}

package member

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/metrics"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cometbft/cometbft/crypto/ed25519"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	cmtversion "github.com/cometbft/cometbft/proto/tendermint/version"
	"github.com/cometbft/cometbft/types"
	"github.com/cometbft/cometbft/version"

	"github.com/crn4/writ/access"
	"github.com/crn4/writ/agent/daemon"
	"github.com/crn4/writ/agent/follow"
	"github.com/crn4/writ/anchor/cmtblock"
	"github.com/crn4/writ/block"
	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/delegation"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/state"
)

const (
	coldChain     = "writ-cold"
	coldStart     = 1_800_000_000
	coldBlockTime = 300 * time.Millisecond
	coldEmpty     = 10
	coldTrust     = 30 * 24 * time.Hour
	coldPageMax   = 512
	coldPageBytes = 4 << 20
	coldUnit      = 100
)

var coldPacking = []int{1, 1, 1, 1, 2, 1, 3, 1, 1, 8}

type coldBlock struct {
	height int64
	at     int64
	txs    [][]byte
	rec    []byte
}

type coldChainData struct {
	g        genesis.Genesis
	blocks   []coldBlock
	top      types.LightBlock
	topTime  time.Time
	deleg    delegation.Delegation
	node     op.KeyID
	ops      int
	txBytes  int
	kinds    map[op.Kind]int
	sampleID types.BlockID
	sample   *types.Commit
	sampleH  int64
	vals     *types.ValidatorSet
	warmDir  string
}

type coldBuilder struct {
	b        testing.TB
	g        genesis.Genesis
	root     sig.PrivateKey
	fold     *fold.Fold
	s        *state.State
	counters map[string]uint64
	keys     map[string]sig.PrivateKey
	eras     map[string]op.EraRef
	now      uint64
	seq      uint64
}

type coldAccept struct{}

func (coldAccept) Verify(sig.Alg, []byte, []byte, *sig.Signature) bool { return true }

func coldMust[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func coldPath(p string) op.Path { return coldMust(op.NewPath(strings.Split(p, "/")...)) }

func coldName(prefix string, i int) string {
	var sb strings.Builder
	sb.WriteString(prefix)
	for {
		sb.WriteByte(byte('a' + i%26))
		if i /= 26; i == 0 {
			break
		}
	}
	return sb.String()
}

func (cb *coldBuilder) key(name string) sig.PrivateKey {
	if k, ok := cb.keys[name]; ok {
		return k
	}
	seed := sha256.Sum256([]byte(name))
	k := coldMust(sig.NewPrivateKey(sig.Ed25519, seed[:]))
	cb.keys[name] = k
	return k
}

func (cb *coldBuilder) pub(name string) op.PubKey {
	k := cb.key(name)
	p := k.Public()
	return coldMust(op.NewPubKey(sig.Ed25519, p.AppendBytes(nil)))
}

func (cb *coldBuilder) op(author, era string, kind op.Kind, cosign []string, body func(*op.Body)) ([]byte, op.FactRef) {
	o := op.Op{ChainID: []byte(coldChain), NotAfter: coldStart + 6*params.Day, Kind: kind}
	if author != "root" {
		o.Author = cb.pub(author).ID()
	}
	if era != "" {
		o.HasEra, o.Era = true, cb.eras[era]
	}
	cb.counters[author]++
	o.Counter = cb.counters[author]
	body(&o.Body)
	msg := op.AppendSigned(nil, &o)
	var root []op.RootSig
	signers := cosign
	if author == "root" {
		rs := coldMust(cb.root.Sign(rand.Reader, msg))
		root = []op.RootSig{{Index: 0, Sig: &rs}}
	} else {
		signers = append([]string{author}, cosign...)
	}
	sigs := make([]*sig.Signature, len(signers))
	for i, name := range signers {
		k := cb.key(name)
		s := coldMust(k.Sign(rand.Reader, msg))
		sigs[i] = &s
	}
	return op.AppendEnvelope(nil, &o, root, sigs), op.FactRef{Author: o.Author, Counter: o.Counter}
}

func (cb *coldBuilder) unit(i int, out [][]byte) [][]byte {
	admin, era := coldName("adm", i), coldName("era", i)
	area := "t1/" + coldName("a", i)
	ar := coldMust(op.NewArea(op.AreaItem{Path: coldPath(area), Subtree: true}))
	caps := coldMust(op.NewCaps(op.Cap{Action: op.ActEnroll, Area: ar}, op.Cap{Action: op.ActRule, Area: ar}, op.Cap{Action: op.ActPool, Area: ar}))
	tx, _ := cb.op("root", "", op.KindGrant, []string{admin}, func(b *op.Body) {
		b.Grant = op.Grant{Subject: cb.pub(admin), Label: []byte(admin), Caps: caps, NodeLimit: 128, DeviceLimit: 128, FactLimit: 256,
			Term: coldStart + 300*params.Day}
	})
	cb.eras[era] = op.EraRef{Counter: cb.counters["root"]}
	out = append(out, tx)
	for j := range 45 {
		node := coldName("n", i*64+j)
		role := "srv"
		if j%2 == 1 {
			role = "dev"
		}
		cb.seq++
		var wg [32]byte
		binary.BigEndian.PutUint64(wg[:], cb.seq)
		wg[31] = 1
		tx, _ := cb.op(admin, era, op.KindEnroll, []string{node}, func(b *op.Body) {
			b.Enroll = op.Enroll{Node: cb.pub(node), WireGuard: wg, Owner: op.Owner{Area: coldPath(area)}, Name: []byte(node),
				Tags: coldMust(op.NewPaths(coldPath(area + "/" + role)))}
		})
		out = append(out, tx)
	}
	for j := range 4 {
		pool := coldName("pool", i*4+j)
		tx, _ := cb.op(admin, era, op.KindPool, []string{pool}, func(b *op.Body) {
			b.Pool = op.Pool{Key: cb.pub(pool), Tags: coldMust(op.NewPaths(coldPath(area + "/ci"))), Owner: coldPath(area), MemberLimit: 8}
		})
		out = append(out, tx)
	}
	var allows []op.FactRef
	retracted := 0
	for j := range 30 {
		src := area + "/ci"
		if j%3 == 2 {
			src = area + "/dev"
		}
		tx, ref := cb.op(admin, era, op.KindAssert, nil, func(b *op.Body) {
			b.Assert = op.Assert{Fact: op.Fact{Kind: op.FactAllow, Source: op.Tag{Path: coldPath(src)}, Destination: op.Tag{Path: coldPath(area + "/srv")},
				Ports: coldMust(op.NewPortRanges(op.PortRange{Proto: op.ProtoTCP, Low: uint16(22 + j), High: uint16(22 + j)})), Prefixes: coldMust(op.NewPrefixes())}}
		})
		out, allows = append(out, tx), append(allows, ref)
		if j >= 10 {
			ref := allows[retracted]
			retracted++
			tx, _ := cb.op(admin, era, op.KindRetract, nil, func(b *op.Body) { b.Retract = op.Retract{Facts: coldMust(op.NewFactRefs(ref))} })
			out = append(out, tx)
		}
	}
	return out
}

func coldAnchorKey(i int) ed25519.PrivKey {
	s := sha256.Sum256([]byte{'c', byte(i)})
	return ed25519.GenPrivKeyFromSecret(s[:])
}

func coldVersion() cmtversion.Consensus { return cmtversion.Consensus{Block: version.BlockProtocol} }

func coldSign(b testing.TB, hdr *types.Header, vals *types.ValidatorSet, pvs []types.PrivValidator) (*types.Commit, types.BlockID) {
	id := types.BlockID{Hash: hdr.Hash(), PartSetHeader: types.PartSetHeader{Total: 1, Hash: make([]byte, 32)}}
	vs := types.NewVoteSet(coldChain, hdr.Height, 0, cmtproto.PrecommitType, vals)
	ext, err := types.MakeExtCommit(id, hdr.Height, 0, vs, pvs, hdr.Time.Add(time.Second), false)
	if err != nil {
		b.Fatal(err)
	}
	return ext.ToCommit(), id
}

func coldRecord(hdr *types.Header, commit *types.Commit, txs [][]byte) []byte {
	list := make(types.Txs, len(txs))
	for i := range txs {
		list[i] = txs[i]
	}
	return coldMust(cmtblock.AppendRecord(nil, hdr, commit, list))
}

func buildCold(b testing.TB, ops int) *coldChainData {
	cb := &coldBuilder{b: b, counters: map[string]uint64{}, keys: map[string]sig.PrivateKey{}, eras: map[string]op.EraRef{}, now: coldStart}
	cb.root = cb.key("root")
	cb.g = genesis.Genesis{ChainID: coldChain, Time: coldStart, Params: params.Default(), Threshold: 1, RootKeys: []genesis.Key{genesis.KeyOf(cb.pub("root"))}}
	var pvs []types.PrivValidator
	var vlist []*types.Validator
	for i := range 4 {
		k := coldAnchorKey(i)
		pvs = append(pvs, types.NewMockPVWithParams(k, false, false))
		vlist = append(vlist, types.NewValidator(ed25519.PubKey(bytes.Clone(k.PubKey().Bytes())), 1))
		cb.g.Anchors = append(cb.g.Anchors, genesis.Anchor{Validator: hex.EncodeToString(k.PubKey().Bytes()), Freshness: genesis.KeyOf(cb.pub(fmt.Sprintf("fresh%d", i)))})
	}
	vals := types.NewValidatorSet(vlist)
	ordered := make([]types.PrivValidator, len(vals.Validators))
	for i, v := range vals.Validators {
		for _, pv := range pvs {
			if pk, _ := pv.GetPubKey(); bytes.Equal(pk.Address(), v.Address) {
				ordered[i] = pv
			}
		}
	}
	s, err := cb.g.State()
	if err != nil {
		b.Fatal(err)
	}
	cb.s, cb.fold = s, fold.New(s, coldAccept{})
	s.Commit()
	out := &coldChainData{g: cb.g, kinds: map[op.Kind]int{}, vals: vals}
	var txs [][]byte
	for i := 0; len(txs) < ops; i++ {
		txs = cb.unit(i, txs)
	}
	txs = txs[:ops]
	lim := s.Params().Limits
	var e op.Envelope
	for _, tx := range txs {
		if err := e.Decode(tx, &lim); err != nil {
			b.Fatal(err)
		}
		out.kinds[e.Op.Kind]++
		out.txBytes += len(tx)
	}
	out.ops = ops
	at := time.Unix(coldStart, 0).UTC()
	h := int64(0)
	var last types.BlockID
	app := s.AppHash()
	header := func(height int64, t time.Time, txs [][]byte) types.Header {
		tt := make([]types.Tx, len(txs))
		for i := range txs {
			tt[i] = txs[i]
		}
		if last.Hash == nil {
			last = types.BlockID{Hash: make([]byte, 32), PartSetHeader: types.PartSetHeader{Total: 1, Hash: make([]byte, 32)}}
		}
		hdr := types.Header{Version: coldVersion(), ChainID: coldChain, Height: height, Time: t, LastBlockID: last,
			LastCommitHash: make([]byte, 32), DataHash: types.Txs(tt).Hash(), ValidatorsHash: vals.Hash(), NextValidatorsHash: vals.Hash(),
			ConsensusHash: make([]byte, 32), AppHash: bytes.Clone(app[:]), LastResultsHash: make([]byte, 32), EvidenceHash: make([]byte, 32),
			ProposerAddress: vals.Validators[0].Address}
		if err := hdr.ValidateBasic(); err != nil {
			b.Fatalf("header %d: %v", height, err)
		}
		return hdr
	}
	errs := make([]error, 16)
	for i, k := 0, 0; i < len(txs); k++ {
		n := min(coldPacking[k%len(coldPacking)], len(txs)-i)
		block := txs[i : i+n]
		i += n
		h += coldEmpty + 1
		at = at.Add((coldEmpty + 1) * coldBlockTime)
		cb.now = uint64(at.Unix())
		hdr := header(h, at, block)
		commit, id := coldSign(b, &hdr, vals, ordered)
		last = id
		if err := cb.fold.Block(block, uint64(at.Unix()), errs[:n]); err != nil {
			b.Fatal(err)
		}
		got := cb.s.Commit()
		for j, e := range errs[:n] {
			if e != nil {
				b.Fatalf("block %d, operation %d: %v", h, j, e)
			}
		}
		app = got
		out.blocks = append(out.blocks, coldBlock{height: h, at: hdr.Time.Unix(), txs: block, rec: coldRecord(&hdr, commit, block)})
	}
	h += coldEmpty + 1
	at = at.Add((coldEmpty + 1) * coldBlockTime)
	top := header(h, at, nil)
	commit, id := coldSign(b, &top, vals, ordered)
	out.top = types.LightBlock{SignedHeader: &types.SignedHeader{Header: &top, Commit: commit}}
	out.topTime = at
	out.sample, out.sampleID, out.sampleH = commit, id, h
	lastUnit := (ops - 1) / coldUnit
	member, wg := cb.pub("member"), [32]byte{7, 7}
	out.deleg = delegation.Delegation{ChainID: []byte(coldChain), Pool: cb.pub(coldName("pool", lastUnit*4)), Member: member, WireGuard: wg,
		NotAfter: uint64(at.Add(time.Hour).Unix()), TrustHeight: uint64(h)}
	out.node = cb.pub(coldName("n", lastUnit*64)).ID()
	return out
}

var (
	coldMu    sync.Mutex
	coldCache = map[int]*coldChainData{}
)

func coldData(b *testing.B, ops int) *coldChainData {
	coldMu.Lock()
	defer coldMu.Unlock()
	if c, ok := coldCache[ops]; ok {
		return c
	}
	t0 := time.Now()
	c := buildCold(b, ops)
	b.Logf("built %d operations in %d blocks with operations, %d tx bytes, kinds %v, in %v", ops, len(c.blocks), c.txBytes, c.kinds, time.Since(t0))
	coldCache[ops] = c
	return c
}

type coldSource struct {
	c      *coldChainData
	pages  int
	bytes  int
	decode time.Duration
}

func (s *coldSource) root() follow.Trust {
	return follow.Trust{Height: s.c.top.Height, Hash: [32]byte(s.c.top.Header.Hash())}
}

func (s *coldSource) follow(ctx context.Context, l *ledger.Ledger, now func() time.Time) error {
	r := s.root()
	p, err := follow.NewPinned(l, r, []follow.Through{s}, now, coldTrust, time.Minute)
	if err != nil {
		return err
	}
	_, err = p.Head(ctx, uint64(r.Height), r.Hash)
	return err
}

func (s *coldSource) answer(from, to int64) []byte {
	bl := s.c.blocks
	lo, hi := 0, len(bl)
	for lo < hi {
		m := (lo + hi) / 2
		if bl[m].height > from {
			hi = m
		} else {
			lo = m + 1
		}
	}
	var body []byte
	n, last := 0, from
	i := lo
	for ; i < len(bl) && bl[i].height <= to && n < coldPageMax; i++ {
		if n > 0 && len(body)+len(bl[i].rec) > coldPageBytes {
			break
		}
		body, n, last = append(body, bl[i].rec...), n+1, bl[i].height
	}
	if (i == len(bl) || bl[i].height > to) && n < coldPageMax {
		last = to
	}
	out := codec.AppendArray(make([]byte, 0, len(body)+32), 2)
	out = codec.AppendUint(out, uint64(last))
	out = codec.AppendArray(out, uint64(n))
	return append(out, body...)
}

func (s *coldSource) Through(_ context.Context, from, to int64) (follow.Page, error) {
	raw := s.answer(from, to)
	if last, _ := follow.DecodePage(raw); last.Last == to && (len(last.Blocks) == 0 || last.Blocks[len(last.Blocks)-1].Header.Height != to) {
		if to != s.c.top.Height {
			return follow.Page{}, follow.ErrSource
		}
		body := raw[len(codec.AppendArray(codec.AppendUint(codec.AppendArray(nil, 2), uint64(to)), uint64(len(last.Blocks)))):]
		raw = codec.AppendArray(codec.AppendUint(codec.AppendArray(nil, 2), uint64(to)), uint64(len(last.Blocks)+1))
		raw = append(append(raw, body...), coldRecord(s.c.top.Header, s.c.top.Commit, nil)...)
	}
	s.pages++
	s.bytes += len(raw)
	t0 := time.Now()
	p, err := follow.DecodePage(raw)
	s.decode += time.Since(t0)
	return p, err
}

type timedVerifier struct {
	n   atomic.Int64
	dur atomic.Int64
}

func (v *timedVerifier) Verify(alg sig.Alg, key []byte, msg []byte, s *sig.Signature) bool {
	t0 := time.Now()
	ok := fold.Ed25519P256{}.Verify(alg, key, msg, s)
	v.dur.Add(int64(time.Since(t0)))
	v.n.Add(1)
	return ok
}

type heapPeak struct {
	stop chan struct{}
	done chan struct{}
	peak uint64
	base uint64
}

func heapNow() uint64 {
	s := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}}
	metrics.Read(s)
	return s[0].Value.Uint64()
}

func watchHeap() *heapPeak {
	runtime.GC()
	h := &heapPeak{stop: make(chan struct{}), done: make(chan struct{}), base: heapNow()}
	h.peak = h.base
	go func() {
		defer close(h.done)
		t := time.NewTicker(time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-h.stop:
				return
			case <-t.C:
				h.peak = max(h.peak, heapNow())
			}
		}
	}()
	return h
}

func (h *heapPeak) end() uint64 {
	h.peak = max(h.peak, heapNow())
	close(h.stop)
	<-h.done
	return h.peak - h.base
}

func allocated() uint64 {
	s := []metrics.Sample{{Name: "/gc/heap/allocs:bytes"}}
	metrics.Read(s)
	return s[0].Value.Uint64()
}

type coldResult struct {
	total, follow, plan, decode, sigs time.Duration
	nsigs                             int64
	pages, bytes                      int
	peak, alloc, retained             uint64
	file                              int64
	build1                            time.Duration
	dir                               string
}

func coldRun(b *testing.B, c *coldChainData, parent string) coldResult {
	b.StopTimer()
	dir, err := os.MkdirTemp(parent, "cold")
	if err != nil {
		b.Fatal(err)
	}
	if err := ledger.Init(dir, &c.g); err != nil {
		b.Fatal(err)
	}
	src := &coldSource{c: c}
	v := &timedVerifier{}
	now := func() time.Time { return c.topTime }
	hp := watchHeap()
	a0 := allocated()
	b.StartTimer()
	t0 := time.Now()
	l, err := ledger.Open(dir, v)
	if err != nil {
		b.Fatal(err)
	}
	if err := src.follow(context.Background(), l, now); err != nil {
		b.Fatal(err)
	}
	t1 := time.Now()
	s, err := NewSource(l, &c.deleg, now, NewBook(Timing{Retry: time.Second, RetryMax: time.Second, Reintroduce: time.Second, Stall: time.Second}, rand.Reader), 60)
	if err != nil {
		b.Fatal(err)
	}
	p, err := s.Plan()
	if err != nil {
		b.Fatal(err)
	}
	targets, err := s.Targets()
	if err != nil {
		b.Fatal(err)
	}
	t2 := time.Now()
	b.StopTimer()
	r := coldResult{total: t2.Sub(t0), follow: t1.Sub(t0), plan: t2.Sub(t1), decode: src.decode, sigs: time.Duration(v.dur.Load()), nsigs: v.n.Load(),
		pages: src.pages, bytes: src.bytes, alloc: allocated() - a0, dir: dir}
	r.peak = hp.end()
	runtime.GC()
	r.retained = heapNow() - hp.base
	runtime.KeepAlive(l)
	runtime.KeepAlive(p)
	if l.Height() != uint64(c.top.Height) || len(targets) == 0 {
		b.Fatalf("at %d of %d, %d targets", l.Height(), c.top.Height, len(targets))
	}
	t3 := time.Now()
	access.NewBuilder().Build(l.State(), l.Time())
	r.build1 = time.Since(t3)
	if fi, err := os.Stat(filepath.Join(dir, ledger.BlocksFile)); err == nil {
		r.file = fi.Size()
	}
	return r
}

func commitCost(c *coldChainData) time.Duration {
	keys := make([][block.KeySize]byte, c.vals.Size())
	for i, v := range c.vals.Validators {
		keys[i] = [block.KeySize]byte(v.PubKey.Bytes())
	}
	set, err := block.NewValidators(keys)
	if err != nil {
		panic(err)
	}
	h, err := cmtblock.Header(c.top.Header)
	if err != nil {
		panic(err)
	}
	cm, err := cmtblock.Commit(c.sample)
	if err != nil {
		panic(err)
	}
	const n = 200
	t0 := time.Now()
	for range n {
		if _, err := block.VerifySigned([]byte(coldChain), &h, &cm, set); err != nil {
			panic(err)
		}
	}
	return time.Since(t0) / n
}

func ms(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }

type noChoice struct{}

func (noChoice) Choice() ([]dataplane.Choice, uint64) { return nil, 0 }

func BenchmarkColdStart(b *testing.B) {
	parent := b.TempDir()
	for _, ops := range []int{1000, 10_000, 30_000, 100_000} {
		b.Run(fmt.Sprintf("ops=%d/member-cold", ops), func(b *testing.B) {
			c := coldData(b, ops)
			per := commitCost(c)
			var r coldResult
			for range b.N {
				if r.dir != "" {
					os.RemoveAll(r.dir)
				}
				r = coldRun(b, c, parent)
			}
			c.warmDir = r.dir
			b.ReportMetric(float64(r.pages), "pages")
			b.ReportMetric(float64(r.bytes)/1e6, "MB")
			b.ReportMetric(float64(len(c.blocks)), "opblocks")
			b.ReportMetric(ms(r.follow), "follow-ms")
			b.ReportMetric(ms(r.plan), "plan-ms")
			b.ReportMetric(ms(r.build1), "table1-ms")
			b.ReportMetric(ms(r.decode), "decode-ms")
			b.ReportMetric(ms(r.sigs), "opsig-ms")
			b.ReportMetric(float64(r.nsigs), "opsigs")
			b.ReportMetric(ms(per*time.Duration(len(c.blocks))), "commit-ms")
			b.ReportMetric(float64(r.peak)/1e6, "peak-MB")
			b.ReportMetric(float64(r.retained)/1e6, "kept-MB")
			b.ReportMetric(float64(r.alloc)/1e6, "alloc-MB")
			b.ReportMetric(float64(r.file)/1e6, "file-MB")
		})
		b.Run(fmt.Sprintf("ops=%d/node-warm", ops), func(b *testing.B) {
			c := coldData(b, ops)
			b.StopTimer()
			if c.warmDir == "" {
				c.warmDir = coldRun(b, c, parent).dir
			}
			r := coldResult{dir: c.warmDir}
			var open, plan, sigs time.Duration
			for range b.N {
				b.StopTimer()
				v := &timedVerifier{}
				b.StartTimer()
				t0 := time.Now()
				l, err := ledger.Open(r.dir, v)
				if err != nil {
					b.Fatal(err)
				}
				t1 := time.Now()
				src, err := daemon.NewLedger(l, c.node, 60, noChoice{})
				if err != nil {
					b.Fatal(err)
				}
				p, err := src.Plan()
				if err != nil {
					b.Fatal(err)
				}
				t2 := time.Now()
				b.StopTimer()
				open, plan, sigs = t1.Sub(t0), t2.Sub(t1), time.Duration(v.dur.Load())
				if l.Height() != uint64(c.top.Height) || len(p.Config.Peers) == 0 {
					b.Fatalf("at %d of %d, %d peers", l.Height(), c.top.Height, len(p.Config.Peers))
				}
			}
			b.ReportMetric(ms(open), "open-ms")
			b.ReportMetric(ms(plan), "plan-ms")
			b.ReportMetric(ms(sigs), "opsig-ms")
		})
	}
}

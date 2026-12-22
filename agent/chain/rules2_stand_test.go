//go:build stand && linux

package chain

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	abci "github.com/cometbft/cometbft/abci/types"
	cmtcfg "github.com/cometbft/cometbft/config"
	rpchttp "github.com/cometbft/cometbft/rpc/client/http"

	"github.com/crn4/writ/agent/clichain"
	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/anchor"
	"github.com/crn4/writ/anchor/anchortest"
	"github.com/crn4/writ/cli"
	cliconfig "github.com/crn4/writ/cli/config"
	"github.com/crn4/writ/cli/queue"
	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/draft"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/keyfile"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
)

const (
	rules2Daily   = 3
	rules2Nodes   = 2
	rules2Lead    = 75
	rules2Slack   = 60
	rules2Margin  = 15
	rules2Checked = 3
)

type rules2Stand struct {
	*anchortest.NetStand
	admin   sig.PrivateKey
	sent    []rules2Sent
	allows  map[[32]byte]bool
	clients []*rpchttp.HTTP
}

type rules2Result struct {
	check, code   uint32
	checkLog, log string
	height        int64
}

type rules2Sent struct {
	what   string
	height int64
	hash   [32]byte
	want   error
	afterT bool
}

func (s *rules2Stand) rpc(i int) *rpchttp.HTTP {
	s.T.Helper()
	if s.clients == nil {
		s.clients = make([]*rpchttp.HTTP, len(s.Anchors))
	}
	if s.clients[i] == nil {
		a := s.Anchors[i]
		cl, err := rpchttp.NewWithTimeout("tcp://"+a.At(a.RPC), "/websocket", 30)
		if err != nil {
			s.T.Fatal(err)
		}
		s.clients[i] = cl
	}
	return s.clients[i]
}

func (s *rules2Stand) sign(o *op.Op, root bool, signers ...*sig.PrivateKey) []byte {
	s.T.Helper()
	o.ChainID = []byte(anchortest.NetChain)
	if o.NotAfter == 0 {
		o.NotAfter = uint64(time.Now().Unix()) + 3600
	}
	lim := params.Default().Limits
	d, err := draft.New(o, op.KeyID{}, &lim)
	if err != nil {
		s.T.Fatal(err)
	}
	if root {
		if err := d.SignRoot(&s.Root, 0, 1, rand.Reader); err != nil {
			s.T.Fatal(err)
		}
	}
	for _, k := range signers {
		if _, err := d.Sign(k, rand.Reader); err != nil {
			s.T.Fatal(err)
		}
	}
	tx, err := d.AppendEnvelope(nil, 1)
	if err != nil {
		s.T.Fatal(err)
	}
	return tx
}

func area(t *testing.T, labels ...string) op.Area {
	t.Helper()
	p, err := op.NewPath(labels...)
	if err != nil {
		t.Fatal(err)
	}
	a, err := op.NewArea(op.AreaItem{Path: p, Subtree: true})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func (s *rules2Stand) era(counter uint64) []byte {
	s.T.Helper()
	caps, err := op.NewCaps(op.Cap{Action: op.ActRule, Area: area(s.T, "t1")})
	if err != nil {
		s.T.Fatal(err)
	}
	o := op.Op{Counter: counter, Kind: op.KindGrant}
	o.Body.Grant = op.Grant{Subject: anchortest.Pub(&s.admin), Label: []byte("admin"), Caps: caps, NodeLimit: rules2Nodes, DeviceLimit: 1,
		FactLimit: 20, Term: uint64(time.Now().Unix()) + 30*params.Day}
	return s.sign(&o, true, &s.admin)
}

func (s *rules2Stand) allow(counter, era uint64) []byte {
	s.T.Helper()
	p, err := op.NewPath("t1")
	if err != nil {
		s.T.Fatal(err)
	}
	ports, err := op.NewPortRanges(op.PortRange{Proto: op.ProtoTCP, Low: 22, High: 22})
	if err != nil {
		s.T.Fatal(err)
	}
	prefixes, err := op.NewPrefixes()
	if err != nil {
		s.T.Fatal(err)
	}
	o := op.Op{Counter: counter, Author: anchortest.Pub(&s.admin).ID(), HasEra: true, Era: op.EraRef{Counter: era}, Kind: op.KindAssert}
	o.Body.Assert = op.Assert{Fact: op.Fact{Kind: op.FactAllow, Source: op.Tag{Path: p}, Destination: op.Tag{Path: p}, Ports: ports, Prefixes: prefixes}}
	tx := s.sign(&o, false, &s.admin)
	s.allows[sha256.Sum256(tx)] = true
	return tx
}

func (s *rules2Stand) sized(counter uint64, size int) []byte {
	s.T.Helper()
	subject := anchortest.Key(s.T, fmt.Sprintf("rules 2 large %d", counter))
	lim := params.Default().Limits
	acts := []op.Action{op.ActGrant, op.ActEnroll, op.ActEnrollOwn, op.ActRule, op.ActRoute, op.ActPool}
	notAfter := uint64(time.Now().Unix()) + 3600
	build := func(items int, pad []int) []byte {
		cs := make([]op.Cap, len(acts))
		k := 0
		for i, act := range acts {
			ai := make([]op.AreaItem, items)
			for j := range ai {
				ls := make([]string, lim.MaxPathDepth)
				for d := range ls {
					extra := 0
					if k < len(pad) {
						extra = pad[k]
					}
					ls[d] = fmt.Sprintf("%c%03d%d", 'a'+i, j, d) + strings.Repeat("x", 25+extra)
					k++
				}
				p, err := op.NewPath(ls...)
				if err != nil {
					s.T.Fatal(err)
				}
				ai[j] = op.AreaItem{Path: p, Subtree: true}
			}
			a, err := op.NewArea(ai...)
			if err != nil {
				s.T.Fatal(err)
			}
			cs[i] = op.Cap{Action: act, Area: a}
		}
		caps, err := op.NewCaps(cs...)
		if err != nil {
			s.T.Fatal(err)
		}
		o := op.Op{Counter: counter, NotAfter: notAfter, Kind: op.KindGrant}
		o.Body.Grant = op.Grant{Subject: anchortest.Pub(&subject), Label: []byte(fmt.Sprintf("large%d", counter)), Caps: caps,
			NodeLimit: 1, DeviceLimit: 1, FactLimit: 10, Term: notAfter + 30*params.Day}
		return s.sign(&o, true, &subject)
	}
	items := 1
	for items < lim.MaxList && len(build(items+1, nil)) <= size {
		items++
	}
	pad := make([]int, len(acts)*items*lim.MaxPathDepth)
	for k := range pad {
		short := size - len(build(items, pad))
		if short == 0 {
			break
		}
		pad[k] = min(short, 33)
	}
	tx := build(items, pad)
	if len(tx) != size {
		s.T.Fatalf("a Grant padded to %d bytes is %d", size, len(tx))
	}
	return tx
}

func (s *rules2Stand) submit(i int, tx []byte) rules2Result {
	s.T.Helper()
	a := s.Anchors[i]
	from := s.Height(a)
	res, err := s.rpc(i).BroadcastTxSync(context.Background(), tx)
	if err != nil {
		s.T.Fatalf("broadcast to %s: %v", s.Names[i], err)
	}
	if res.Code != 0 {
		return rules2Result{check: res.Code, checkLog: res.Log}
	}
	hash := sha256.Sum256(tx)
	deadline := time.Now().Add(120 * time.Second)
	for h := from + 1; ; {
		if time.Now().After(deadline) {
			s.T.Fatalf("an operation sent to %s at height %d is in no block up to %d within 120 s", s.Names[i], from, h-1)
		}
		if s.Height(a) <= h {
			time.Sleep(200 * time.Millisecond)
			continue
		}
		if code, log, ok := s.find(i, h, hash); ok {
			return rules2Result{height: h, code: code, log: log}
		}
		h++
	}
}

func (s *rules2Stand) inBlock(i int, what string, tx []byte, want error, afterT bool) int64 {
	s.T.Helper()
	res := s.submit(i, tx)
	if res.check != 0 {
		s.T.Fatalf("%s: %s refused it at CheckTx: %s", what, s.Names[i], res.checkLog)
	}
	if want == nil && res.code != 0 || want != nil && res.log != want.Error() {
		s.T.Fatalf("%s in block %d: code %d %q, want %v", what, res.height, res.code, res.log, want)
	}
	s.sent = append(s.sent, rules2Sent{what: what, height: res.height, hash: sha256.Sum256(tx), want: want, afterT: afterT})
	return res.height
}

func (s *rules2Stand) budget(counter *uint64, era uint64, afterT bool, deadline time.Time) int {
	s.T.Helper()
	n := 0
	for {
		tx := s.allow(*counter, era)
		res := s.submit(rules2Checked, tx)
		if !deadline.IsZero() && time.Now().After(deadline) {
			s.T.Fatalf("the admin's operation %d answered after %v, too close to T for the checked anchor's probes", *counter, deadline)
		}
		if res.check != 0 {
			if res.checkLog != fold.ErrDaily.Error() {
				s.T.Fatalf("the checked anchor refused the admin's operation %d with %q, want the daily limit", *counter, res.checkLog)
			}
			s.inBlock(0, fmt.Sprintf("the admin's operation %d over the budget", *counter), tx, fold.ErrDaily, afterT)
			return n
		}
		if res.code != 0 {
			s.T.Fatalf("the admin's operation %d in block %d: %s", *counter, res.height, res.log)
		}
		s.sent = append(s.sent, rules2Sent{what: fmt.Sprintf("the admin's operation %d", *counter), height: res.height, hash: sha256.Sum256(tx), afterT: afterT})
		n++
		*counter++
		if n > 2*(rules2Daily+rules2Nodes) {
			s.T.Fatalf("the admin's operations are never refused: %d taken", n)
		}
	}
}

func (s *rules2Stand) find(i int, h int64, hash [32]byte) (uint32, string, bool) {
	s.T.Helper()
	b, err := s.rpc(i).Block(context.Background(), &h)
	if err != nil {
		s.T.Fatalf("%s block %d: %v", s.Names[i], h, err)
	}
	for k, tx := range b.Block.Txs {
		if sha256.Sum256(tx) == hash {
			r := s.results(i, h, len(b.Block.Txs))
			return r[k].Code, r[k].Log, true
		}
	}
	return 0, "", false
}

func (s *rules2Stand) results(i int, h int64, n int) []*abci.ExecTxResult {
	s.T.Helper()
	r, err := s.rpc(i).BlockResults(context.Background(), &h)
	if err != nil {
		s.T.Fatalf("%s results of block %d: %v", s.Names[i], h, err)
	}
	if len(r.TxsResults) != n {
		s.T.Fatalf("%s block %d: %d results for %d operations", s.Names[i], h, len(r.TxsResults), n)
	}
	return r.TxsResults
}

func (s *rules2Stand) taken(i int, from, to int64, T uint64) [2]int {
	s.T.Helper()
	var out [2]int
	for h := from; h <= to; h++ {
		b, err := s.rpc(i).Block(context.Background(), &h)
		if err != nil {
			s.T.Fatalf("%s block %d: %v", s.Names[i], h, err)
		}
		if len(b.Block.Txs) == 0 {
			continue
		}
		r := s.results(i, h, len(b.Block.Txs))
		for k, tx := range b.Block.Txs {
			if s.allows[sha256.Sum256(tx)] && r[k].Code == 0 {
				if uint64(b.Block.Time.Unix()) >= T {
					out[1]++
				} else {
					out[0]++
				}
			}
		}
	}
	return out
}

func (s *rules2Stand) verdict(i int, h int64, hash [32]byte) (uint32, string) {
	s.T.Helper()
	code, log, ok := s.find(i, h, hash)
	if !ok {
		s.T.Fatalf("%s block %d does not hold the operation", s.Names[i], h)
	}
	return code, log
}

func (s *rules2Stand) appHash(i int, h int64) []byte {
	s.T.Helper()
	for deadline := time.Now().Add(60 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		if b, err := s.rpc(i).Block(context.Background(), &h); err == nil {
			return b.Block.AppHash
		}
		if time.Now().After(deadline) {
			s.T.Fatalf("%s has no block %d", s.Names[i], h)
		}
	}
}

func (s *rules2Stand) sameAfter(what string, h int64) {
	s.T.Helper()
	want := s.appHash(0, h+1)
	for i := 1; i < len(s.Anchors); i++ {
		if got := s.appHash(i, h+1); !bytes.Equal(got, want) {
			s.T.Fatalf("%s: the state after block %d on %s is %X, on %s %X", what, h, s.Names[i], got, s.Names[0], want)
		}
	}
}

func (s *rules2Stand) waitBlockTime(at uint64) {
	s.T.Helper()
	for i := range s.Anchors {
		for deadline := time.Now().Add(time.Duration(rules2Lead+60) * time.Second); ; time.Sleep(200 * time.Millisecond) {
			st, err := s.rpc(i).Status(context.Background())
			if err == nil && st.SyncInfo.LatestBlockTime.Unix() >= int64(at) {
				break
			}
			if time.Now().After(deadline) {
				s.T.Fatalf("%s: no block at or after %d", s.Names[i], at)
			}
		}
	}
}

func (s *rules2Stand) blockTime(h int64) uint64 {
	s.T.Helper()
	b, err := s.rpc(0).Block(context.Background(), &h)
	if err != nil {
		s.T.Fatal(err)
	}
	return uint64(b.Block.Time.Unix())
}

type rules2CLI struct {
	t   *testing.T
	e   *cli.Env
	out bytes.Buffer
	now uint64
}

var rules2Applied = regexp.MustCompile(`root:2 applied in block (\d+)`)

func newRules2CLI(t *testing.T, root *sig.PrivateKey) *rules2CLI {
	t.Helper()
	c := cliconfig.Default(t.TempDir())
	c.KDF = keyfile.KDF{Time: 1, MemoryKiB: 8 << 10, Threads: 1}
	o := &rules2CLI{t: t}
	o.e = &cli.Env{Config: c, Out: &o.out, Rand: rand.Reader, Now: func() uint64 { return o.now },
		Passphrase: func(string, bool) ([]byte, error) { return []byte("pw"), nil }, Chain: clichain.New()}
	b, err := keyfile.Seal(root, []byte("pw"), c.KDF, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(c.Keys(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := keyfile.Write(filepath.Join(c.Keys(), "owner.key"), b); err != nil {
		t.Fatal(err)
	}
	return o
}

func (o *rules2CLI) exec(now uint64, args ...string) (string, error) {
	o.now = now
	o.out.Reset()
	err := cli.Run(o.e, args)
	out := o.out.String()
	o.t.Logf("writ %s (clock %d):\n%s", strings.Join(args, " "), now, out)
	return out, err
}

func (o *rules2CLI) must(now uint64, args ...string) string {
	o.t.Helper()
	out, err := o.exec(now, args...)
	if err != nil {
		o.t.Fatalf("writ %s: %v", strings.Join(args, " "), err)
	}
	return out
}

func (o *rules2CLI) queued() []string {
	o.t.Helper()
	q := queue.New(o.e.Config.Queue())
	cs, err := q.Counters(op.KeyID{})
	if err != nil {
		o.t.Fatal(err)
	}
	out := make([]string, len(cs))
	for i, c := range cs {
		out[i] = strconv.FormatUint(c, 10)
	}
	return out
}

func (o *rules2CLI) envelope(name string) ([]byte, op.Op) {
	o.t.Helper()
	lim := params.Default().Limits
	d, err := queue.New(o.e.Config.Queue()).Get(op.KeyID{}, name, &lim)
	if err != nil {
		o.t.Fatal(err)
	}
	tx, err := d.AppendEnvelope(nil, 1)
	if err != nil {
		o.t.Fatal(err)
	}
	return tx, d.Op
}

func (s *rules2Stand) upgradeByCLI(o *rules2CLI, T uint64, first int) int64 {
	s.T.Helper()
	wall := func() uint64 { return uint64(time.Now().Unix()) }
	cmd := []string{"op", "upgrade", "-as", "root", "-version", "2", "-at", fmt.Sprintf("@%d", T)}
	if _, err := o.exec(wall(), cmd...); !errors.Is(err, cli.ErrValue) || !strings.Contains(err.Error(), "1 to 29 days") {
		s.T.Fatalf("writ op upgrade with T %d s ahead of the operator's clock: %v, want the lead refused", T-wall(), err)
	}
	if q := o.queued(); len(q) != 0 {
		s.T.Fatalf("a refused Upgrade was queued: %v", q)
	}
	clock := T - params.Day - rules2Slack
	if out := o.must(clock, cmd...); !strings.Contains(out, "queued root:2\n") {
		s.T.Fatalf("writ op upgrade queued no root:2:\n%s", out)
	}
	o.must(clock, "sign", "root:2", "-key", "owner")
	tx, got := o.envelope("2")
	want := op.Upgrade{Version: 2, At: T}
	if got.Kind != op.KindUpgrade || got.Body.Upgrade != want || got.Counter != 2 || !got.Author.IsRoot() || string(got.ChainID) != anchortest.NetChain {
		s.T.Fatalf("the CLI's draft: kind %v counter %d chain %q, %+v; want an Upgrade %+v by the root, counter 2 on %q",
			got.Kind, got.Counter, got.ChainID, got.Body.Upgrade, want, anchortest.NetChain)
	}

	if out := o.must(wall(), "chain", "submit"); !strings.Contains(out, "not sent") || !strings.Contains(out, "less than a day ahead") {
		s.T.Fatalf("writ chain submit with T %d s ahead of the operator's clock did not hold the Upgrade:\n%s", T-wall(), out)
	}
	if q := o.queued(); len(q) != 1 || q[0] != "2" {
		s.T.Fatalf("the held Upgrade left the queue: %v", q)
	}
	at := codec.AppendUint(nil, T)
	later := codec.AppendUint(nil, T+1)
	if bytes.Count(tx, at) != 1 || len(later) != len(at) {
		s.T.Fatalf("T %d is %d times in the CLI's Upgrade", T, bytes.Count(tx, at))
	}
	res := s.submit(rules2Checked, bytes.Replace(tx, at, later, 1))
	if res.check == 0 || res.checkLog != fold.ErrSignature.Error() {
		s.T.Fatalf("the CLI's Upgrade with T moved a second: %s answered %q at CheckTx (block %d, code %d), want %v", s.Names[rules2Checked], res.checkLog, res.height, res.code, fold.ErrSignature)
	}

	o.e.Rand = bytes.NewReader([]byte{byte(first)})
	out := o.must(clock, "chain", "submit")
	o.e.Rand = rand.Reader
	m := rules2Applied.FindStringSubmatch(out)
	if m == nil || !strings.Contains(out, "root:2 committed in block") {
		s.T.Fatalf("writ chain submit through %s did not apply root:2 by its answer:\n%s", s.Names[rules2Checked], out)
	}
	h, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil {
		s.T.Fatal(err)
	}
	s.sameAfter("the CLI's Upgrade", h)
	hash := sha256.Sum256(tx)
	for i := range s.Anchors {
		if code, log := s.verdict(i, h, hash); code != 0 {
			s.T.Fatalf("%s: the CLI's Upgrade in block %d: code %d %q", s.Names[i], h, code, log)
		}
	}
	if q := o.queued(); len(q) != 0 {
		s.T.Fatalf("the applied Upgrade stays queued: %v", q)
	}
	s.sent = append(s.sent, rules2Sent{what: "the CLI's Upgrade to rules 2", height: h, hash: hash})
	return h
}

func awayFromMidnight(t *testing.T, need time.Duration) {
	now := time.Now().UTC()
	next := now.Truncate(24 * time.Hour).Add(24 * time.Hour)
	if next.Sub(now) < need {
		t.Logf("waiting %v for the UTC day to turn: the daily count would reset during the stand", next.Sub(now).Round(time.Second))
		time.Sleep(next.Sub(now) + 5*time.Second)
	}
}

func TestRulesTwoUpgradeOnAnAnchorNetwork(t *testing.T) {
	if testing.Short() {
		t.Skip("runs CometBFT anchors")
	}
	s := &rules2Stand{NetStand: anchortest.NewNetStand(t, 4, 3), admin: anchortest.Key(t, "rules 2 admin"), allows: map[[32]byte]bool{}}
	awayFromMidnight(t, 10*time.Minute)
	t.Setenv("WRIT_STAND_UNCHECKED", "1")
	unchecked := anchortest.BuildTemp(t, "standunchecked")
	for i := range rules2Checked {
		s.Anchors[i].Bin = unchecked
	}
	s.AddressedGenesis(func(g *genesis.Genesis) { g.Params.DailyOps = rules2Daily }, 0, 1, 2, 3)
	for _, a := range s.Anchors {
		s.Tune(a, func(nc *anchor.NodeConfig) {
			nc.P2P, nc.Service, nc.Reflect = "tcp://"+a.At(a.P2P), "tcp://"+a.At(a.SV), "udp://"+a.At(a.SV)
			nc.PublicEndpoint = a.At(a.SV)
		})
		s.Start(a)
	}
	for _, a := range s.Anchors {
		s.WaitHeight(a, 2, 60*time.Second)
	}
	checked := s.Anchors[rules2Checked]
	light := config.Default().Light
	light.TrustHeight, light.TrustHash, light.Snapshot = 1, s.BlockHash(checked, 1), false
	ctx, cancel := context.WithCancel(context.Background())
	w, done := watch(t, ctx, Params{Genesis: s.GFile, Dir: t.TempDir(), Anchors: []config.Anchor{{URL: checked.URL(), Reflect: checked.At(checked.SV), Relay: checked.At(anchortest.RelayPort)}},
		RelayPort: anchortest.RelayPort, Light: light, Freshness: config.Freshness{TTL: config.Duration(8 * time.Second), Slack: config.Duration(12 * time.Second),
			Timeout: config.Duration(2 * time.Second), Lag: config.Duration(8 * time.Second), Window: config.Duration(time.Minute), PPM: 100, LogEvery: config.Duration(time.Minute)}})
	defer func() {
		cancel()
		<-done
	}()
	for deadline := time.Now().Add(60 * time.Second); !w.fresh.Load(); time.Sleep(300 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the client is not fresh before the upgrade")
		}
	}

	const eraCounter, largeBefore, largeAfter = 1, 3, 4
	s.inBlock(rules2Checked, "the admin's era", s.era(eraCounter), nil, false)
	o := newRules2CLI(t, &s.Root)
	cc := cmtcfg.DefaultConfig()
	cc.SetRoot(checked.Home)
	o.must(uint64(time.Now().Unix()), "chain", "init", "-genesis", cc.GenesisFile(), "-rpc", checked.URL())
	began := time.Now()
	T := uint64(began.Unix()) + rules2Lead
	first := slices.Index(w.list().URLs(), checked.URL())
	if first < 0 {
		t.Fatalf("%s is not in the client's roster %v", checked.URL(), w.list().URLs())
	}
	hUp := s.upgradeByCLI(o, T, first)
	t.Logf("the CLI drafted, signed and submitted the Upgrade with T %d in %v; %d s left to T", T, time.Since(began).Round(time.Millisecond), int64(T)-time.Now().Unix())

	counter := uint64(1)
	before := s.budget(&counter, eraCounter, false, time.Unix(int64(T)-rules2Margin, 0))
	hBig := s.inBlock(0, "a large operation before T", s.sized(largeBefore, params.MaxOpBytes+1), nil, false)
	if bt := s.blockTime(hBig); bt >= T {
		t.Fatalf("the large operation's block %d is at %d, not before T %d", hBig, bt, T)
	}
	s.sameAfter("the large operation before T", hBig)

	s.waitBlockTime(T + rules2Margin)
	after := s.budget(&counter, eraCounter, true, time.Time{})
	hBig2 := s.inBlock(0, "a large operation after T", s.sized(largeAfter, params.MaxOpBytes+1), fold.ErrOpSize, true)
	if bt := s.blockTime(hBig2); bt < T {
		t.Fatalf("the large operation's block %d is at %d, before T %d", hBig2, bt, T)
	}
	s.sameAfter("the large operation after T", hBig2)

	if before != rules2Daily || after != rules2Nodes {
		t.Fatalf("the admin's operations taken: %d before T, %d more after; want %d (the daily limit) and %d (its era's node limit)", before, after, rules2Daily, rules2Nodes)
	}
	for i := range s.Anchors {
		for _, x := range s.sent {
			code, log := s.verdict(i, x.height, x.hash)
			if x.want == nil && code != 0 || x.want != nil && log != x.want.Error() {
				t.Fatalf("%s: %s in block %d: code %d %q, want %v", s.Names[i], x.what, x.height, code, log, x.want)
			}
			if i == 0 && (s.blockTime(x.height) >= T) != x.afterT {
				t.Fatalf("%s in block %d at %d is on the wrong side of T %d", x.what, x.height, s.blockTime(x.height), T)
			}
		}
		taken := s.taken(i, hUp, hBig2, T)
		t.Logf("%s: by its own blocks %d..%d it took %d of the admin's operations before T and %d after; every verdict as on the others", s.Names[i], hUp, hBig2, taken[0], taken[1])
		if taken != [2]int{rules2Daily, rules2Nodes} {
			t.Fatalf("%s took %v of the admin's operations, want [%d %d]", s.Names[i], taken, rules2Daily, rules2Nodes)
		}
	}

	top := hBig2 + 1
	var head ledgerHead
	for deadline := time.Now().Add(90 * time.Second); ; time.Sleep(300 * time.Millisecond) {
		if head = w.ledger(); head.height >= uint64(top) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the client is at height %d, want %d", head.height, top)
		}
	}
	for i := range s.Anchors {
		if got := s.appHash(i, int64(head.height)+1); !bytes.Equal(got, head.hash[:]) {
			t.Fatalf("the client's state at height %d is %X, %s's %X", head.height, head.hash, s.Names[i], got)
		}
	}
	if head.version != 2 || w.update.Load() || w.stale.Load() != 0 || !w.fresh.Load() {
		t.Fatalf("the client after T: rules %d, needs an update %v, went stale %d times, fresh %v", head.version, w.update.Load(), w.stale.Load(), w.fresh.Load())
	}
	t.Logf("Upgrade in block %d, T %d; large operations in blocks %d (taken) and %d (refused: %v); the client at %d on rules %d with the anchors' state",
		hUp, T, hBig, hBig2, fold.ErrOpSize, head.height, head.version)
}

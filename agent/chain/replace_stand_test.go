//go:build stand && linux

package chain

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	cmtcfg "github.com/cometbft/cometbft/config"
	"golang.org/x/sys/unix"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/anchor"
	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/draft"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
)

const (
	replacePulse   = 5 * time.Second
	replaceRenewal = 3600
	replaceAfter   = 45 * time.Second
	replacePoll    = 250 * time.Millisecond
	clientTTL      = 8 * time.Second
	clientLag      = 2*replacePulse + 2*time.Second
	clientTimeout  = 2 * time.Second
	clientRetry    = 2 * clientTimeout
	clockMatch     = 1500 * time.Millisecond
	clockError     = 5 * time.Second
)

type membership struct {
	at  time.Duration
	set []int
}

type replaceStand struct {
	*rosterStand
	names       []string
	keys        []fresh.Anchor
	counter     uint64
	tls         *tls.Config
	mu          sync.Mutex
	members     []membership
	obs         []observation
	began       time.Time
	source      int
	sets        map[uint64][]int
	stopMonitor func()
}

type observation struct {
	round     int
	at        time.Duration
	who       int
	code      int
	clockBad  bool
	undecoded bool
	pulse     fresh.Pulse
	clock     uint64
	cur       fresh.Pulse
	hasCur    bool
}

func newReplaceStand(t *testing.T, n int) *replaceStand {
	s := &replaceStand{rosterStand: newRosterStand(t, n), sets: map[uint64][]int{}}
	for i, a := range s.anchors {
		s.names = append(s.names, fmt.Sprintf("%c", 'A'+i))
		pk, err := a.anchor.Freshness.PubKey()
		if err != nil {
			t.Fatal(err)
		}
		k, err := sig.ParsePublicKey(pk.Alg, pk.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		s.keys = append(s.keys, fresh.Anchor{ID: pk.ID(), Key: k})
	}
	s.tls = anchortls.Client([]byte(standChain), func() ([]fresh.Anchor, error) { return s.keys, nil }, time.Now)
	return s
}

func (s *replaceStand) endpoint(i int) op.Endpoint {
	a := s.anchors[i]
	ep := op.Endpoint{Addr: op.AddressOf(a.ip), Port: uint16(a.sv), P2PPort: uint16(a.p2p)}
	if _, err := hex.Decode(ep.NodeID[:], []byte(a.id)); err != nil {
		s.t.Fatal(err)
	}
	return ep
}

func (s *replaceStand) addressedGenesis(set ...int) {
	s.t.Helper()
	g := genesis.Genesis{ChainID: standChain, Time: uint64(time.Now().Unix()), AppVersion: 1, Params: params.Default(), Threshold: 1,
		RootKeys: []genesis.Key{genesis.KeyOf(rootPub(&s.root))}}
	for _, i := range set {
		a := s.anchors[i].anchor
		ep := s.endpoint(i)
		a.Endpoint = ep.String()
		g.Anchors = append(g.Anchors, a)
	}
	doc, err := anchor.CometGenesis(&g)
	if err != nil {
		s.t.Fatal(err)
	}
	for _, a := range s.anchors {
		cfg := cmtcfg.DefaultConfig()
		cfg.SetRoot(a.home)
		if err := doc.SaveAs(cfg.GenesisFile()); err != nil {
			s.t.Fatal(err)
		}
	}
	b, err := genesis.Marshal(&g)
	if err != nil {
		s.t.Fatal(err)
	}
	s.gfile = filepath.Join(s.t.TempDir(), "writ-genesis.json")
	if err := os.WriteFile(s.gfile, b, 0o644); err != nil {
		s.t.Fatal(err)
	}
}

func (s *replaceStand) quiet(a *standAnchor) {
	s.tune(a, func(nc *anchor.NodeConfig) {
		nc.P2P, nc.Service, nc.Reflect = "tcp://"+a.at(a.p2p), "tcp://"+a.at(a.sv), "udp://"+a.at(a.sv)
		nc.PublicEndpoint = a.at(a.sv)
		nc.CommitTimeoutMS, nc.App.RenewalSeconds, nc.PulseSeconds = 1000, replaceRenewal, int64(replacePulse/time.Second)
	})
}

func (s *replaceStand) sign(o *op.Op, cosigners ...*sig.PrivateKey) []byte {
	s.t.Helper()
	s.counter++
	o.ChainID, o.Counter, o.NotAfter = []byte(standChain), s.counter, uint64(time.Now().Unix())+3600
	lim := params.Default().Limits
	d, err := draft.New(o, op.KeyID{}, &lim)
	if err != nil {
		s.t.Fatal(err)
	}
	if err := d.SignRoot(&s.root, 0, 1, rand.Reader); err != nil {
		s.t.Fatal(err)
	}
	for _, k := range cosigners {
		if _, err := d.Sign(k, rand.Reader); err != nil {
			s.t.Fatal(err)
		}
	}
	tx, err := d.AppendEnvelope(nil, 1)
	if err != nil {
		s.t.Fatal(err)
	}
	return tx
}

func (s *replaceStand) grant() []byte {
	s.t.Helper()
	subject, err := sig.GenerateKey(sig.Ed25519, rand.Reader)
	if err != nil {
		s.t.Fatal(err)
	}
	p, _ := op.NewPath("t1")
	area, _ := op.NewArea(op.AreaItem{Path: p, Subtree: true})
	caps, _ := op.NewCaps(op.Cap{Action: op.ActEnroll, Area: area})
	o := op.Op{Kind: op.KindGrant}
	o.Body.Grant = op.Grant{Subject: rootPub(&subject), Label: []byte("admin"), Caps: caps, NodeLimit: 2, DeviceLimit: 2,
		FactLimit: 20, Term: uint64(time.Now().Unix()) + 30*params.Day}
	return s.sign(&o, &subject)
}

func (s *replaceStand) replacement(remove, add []int) []byte {
	s.t.Helper()
	var rv []op.ValidatorKey
	for _, i := range remove {
		raw, err := hex.DecodeString(s.anchors[i].anchor.Validator)
		if err != nil {
			s.t.Fatal(err)
		}
		rv = append(rv, op.ValidatorKey(raw))
	}
	var ad []op.Anchor
	for _, i := range add {
		raw, err := hex.DecodeString(s.anchors[i].anchor.Validator)
		if err != nil {
			s.t.Fatal(err)
		}
		fk, err := s.anchors[i].anchor.Freshness.PubKey()
		if err != nil {
			s.t.Fatal(err)
		}
		ad = append(ad, op.Anchor{Validator: op.ValidatorKey(raw), Freshness: fk, HasEndpoint: true, Endpoint: s.endpoint(i)})
	}
	rm, err := op.NewValidators(rv...)
	if err != nil {
		s.t.Fatal(err)
	}
	as, err := op.NewAnchors(ad...)
	if err != nil {
		s.t.Fatal(err)
	}
	var keys []*sig.PrivateKey
	for _, i := range add {
		k, err := anchor.LoadFreshness(filepath.Join(s.anchors[i].home, anchor.FreshnessFile))
		if err != nil {
			s.t.Fatal(err)
		}
		keys = append(keys, &k)
	}
	o := op.Op{Kind: op.KindAnchorSet}
	o.Body.AnchorSet = op.AnchorSet{Remove: rm, Add: as}
	return s.sign(&o, keys...)
}

func (s *replaceStand) submit(to int, tx []byte) int64 {
	s.t.Helper()
	var res struct {
		CheckTx struct {
			Code int    `json:"code"`
			Log  string `json:"log"`
		} `json:"check_tx"`
		TxResult struct {
			Code int    `json:"code"`
			Log  string `json:"log"`
		} `json:"tx_result"`
		Height int64 `json:"height,string"`
	}
	if err := s.rpc(s.anchors[to], "broadcast_tx_commit?tx=0x"+hex.EncodeToString(tx), &res); err != nil || res.CheckTx.Code != 0 || res.TxResult.Code != 0 {
		s.t.Fatalf("submit to %s: %v %+v", s.names[to], err, res)
	}
	return res.Height
}

func (s *replaceStand) post(i int, path string, body []byte) (int, []byte, error) {
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: s.tls, DisableKeepAlives: true}}
	res, err := c.Post(s.anchors[i].url()+path, "application/cbor", bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	return res.StatusCode, b, err
}

func (s *replaceStand) introduce(tx []byte, to ...int) {
	s.t.Helper()
	for _, i := range to {
		code, b, err := s.post(i, "/introduce", tx)
		if err != nil || code != http.StatusOK {
			s.t.Fatalf("introduce to %s: %d %v %s", s.names[i], code, err, b)
		}
	}
}

func (s *replaceStand) signers(set []int) []fresh.Signer {
	out := make([]fresh.Signer, 0, len(set))
	for _, i := range set {
		out = append(out, fresh.Signer{Anchor: s.keys[i], Power: 1})
	}
	return out
}

func (s *replaceStand) who(id op.KeyID) int {
	return slices.IndexFunc(s.keys, func(k fresh.Anchor) bool { return k.ID == id })
}

func (s *replaceStand) ask(i int, peer bool) (int, *fresh.Answer, error) {
	var nonce fresh.Nonce
	rand.Read(nonce[:])
	req := fresh.AppendPulseRequest(nil, &nonce)
	if peer {
		req = fresh.AppendPeerRequest(nil, &nonce)
	}
	code, b, err := s.post(i, "/fresh", req)
	if err != nil || code != http.StatusOK {
		return code, nil, err
	}
	a, err := fresh.DecodeAnswer(b)
	if err != nil {
		return code, nil, err
	}
	return code, &a, nil
}

func (s *replaceStand) serveQuiet(a *standAnchor) {
	s.t.Helper()
	s.quiet(a)
	s.start(a)
	deadline := time.Now().Add(30 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp", a.at(a.sv), time.Second)
		if err == nil {
			conn.Close()
			return
		}
		if time.Now().After(deadline) {
			s.t.Fatalf("%s serves nothing: %v", a.home, err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func (s *replaceStand) ready(i int, head *standAnchor, within time.Duration) {
	s.t.Helper()
	deadline := time.Now().Add(within)
	for {
		h := s.height(head)
		_, c, err := s.ask(i, true)
		if err == nil && c != nil && s.height(s.anchors[i]) >= h && c.Pulse.Height >= uint64(h) && slices.Contains(sigsOf(s, c), i) {
			if code, _, _ := s.ask(i, false); code == http.StatusOK {
				return
			}
		}
		if time.Now().After(deadline) {
			s.t.Fatalf("newcomer %s not ready within %v: height %d, head %d", s.names[i], within, s.height(s.anchors[i]), h)
		}
		time.Sleep(300 * time.Millisecond)
	}
}

func sigsOf(s *replaceStand, a *fresh.Answer) []int {
	var out []int
	for _, sg := range a.Pulse.Sigs {
		out = append(out, s.who(sg.Anchor))
	}
	return out
}

func (s *replaceStand) exited(i int, within time.Duration) {
	s.t.Helper()
	a := s.anchors[i]
	done := make(chan error, 1)
	go func() { done <- a.proc.Wait() }()
	select {
	case err := <-done:
		a.proc = nil
		if err != nil {
			s.t.Fatalf("%s exited with %v", s.names[i], err)
		}
	case <-time.After(within):
		s.t.Fatalf("%s still runs %v after its removal", s.names[i], within)
	}
}

func (s *replaceStand) freshAll(within time.Duration, is ...int) {
	s.t.Helper()
	deadline := time.Now().Add(within)
	for _, i := range is {
		for code, _, _ := s.ask(i, false); code != http.StatusOK; code, _, _ = s.ask(i, false) {
			if time.Now().After(deadline) {
				s.t.Fatalf("%s answers /fresh %d after %v", s.names[i], code, within)
			}
			time.Sleep(300 * time.Millisecond)
		}
	}
}

func (s *replaceStand) label(is []int) string {
	var b strings.Builder
	for _, i := range is {
		if i < 0 {
			b.WriteByte('?')
			continue
		}
		b.WriteString(s.names[i])
	}
	return b.String()
}

func kernelSynced() bool {
	var t unix.Timex
	st, err := unix.Adjtimex(&t)
	return err == nil && st != unix.TIME_ERROR && t.Status&unix.STA_UNSYNC == 0 && time.Duration(t.Maxerror)*time.Microsecond <= clockError
}

func (s *replaceStand) observe(i int) observation {
	before := kernelSynced()
	o := observation{at: time.Since(s.began), who: i}
	code, a, _ := s.ask(i, false)
	o.code, o.undecoded = code, code == http.StatusOK && a == nil
	if a != nil {
		o.pulse, o.clock = a.Pulse, a.Clock
	}
	o.clockBad = !before || !kernelSynced()
	if _, c, err := s.ask(i, true); err == nil && c != nil {
		o.cur, o.hasCur = c.Pulse, true
	}
	return o
}

func (s *replaceStand) monitor() (add func(...int), drop func(...int)) {
	var mu sync.Mutex
	var watching []int
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		for round := 0; ctx.Err() == nil; round++ {
			mu.Lock()
			now := slices.Clone(watching)
			mu.Unlock()
			for _, i := range now {
				o := s.observe(i)
				o.round = round
				s.mu.Lock()
				s.obs = append(s.obs, o)
				s.mu.Unlock()
			}
			select {
			case <-ctx.Done():
			case <-time.After(replacePoll):
			}
		}
	}()
	var once sync.Once
	s.stopMonitor = func() {
		once.Do(func() {
			cancel()
			<-done
		})
	}
	s.t.Cleanup(s.stopMonitor)
	return func(is ...int) {
			mu.Lock()
			watching = append(watching, is...)
			mu.Unlock()
		}, func(is ...int) {
			mu.Lock()
			watching = slices.DeleteFunc(watching, func(i int) bool { return slices.Contains(is, i) })
			mu.Unlock()
		}
}

func (s *replaceStand) setMembers(set []int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.members = append(s.members, membership{at: time.Since(s.began), set: slices.Clone(set)})
}

func (s *replaceStand) member(i int, at time.Duration) bool {
	var set []int
	for _, m := range s.members {
		if m.at <= at {
			set = m.set
		}
	}
	return slices.Contains(set, i)
}

func (s *replaceStand) validatorsAt(h uint64) []int {
	s.t.Helper()
	var res struct {
		Validators []struct {
			PubKey struct {
				Value []byte `json:"value"`
			} `json:"pub_key"`
		} `json:"validators"`
	}
	if err := s.rpc(s.anchors[s.source], fmt.Sprintf("validators?height=%d&per_page=100", h), &res); err != nil {
		s.t.Fatalf("validators at %d: %v", h, err)
	}
	var out []int
	for _, v := range res.Validators {
		out = append(out, slices.IndexFunc(s.anchors, func(a *standAnchor) bool { return a.anchor.Validator == hex.EncodeToString(v.PubKey.Value) }))
	}
	slices.Sort(out)
	return out
}

func (s *replaceStand) setAt(h uint64) []int {
	if set, ok := s.sets[h]; ok {
		return set
	}
	set := s.validatorsAt(h + 1)
	s.sets[h] = set
	return set
}

func (s *replaceStand) counted(p *fresh.Pulse) (uint64, bool) {
	if p.Height == 0 {
		return 0, false
	}
	return fresh.PulseTime([]byte(standChain), p, s.signers(s.setAt(p.Height)))
}

func (s *replaceStand) heights(from, to uint64) {
	for h := from; h <= to; h++ {
		set := s.setAt(h)
		first := time.Duration(-1)
		most := map[int][]int{}
		for _, o := range s.obs {
			if _, ok := s.counted(&o.pulse); ok && o.code == http.StatusOK && o.pulse.Height == h && first < 0 {
				first = o.at
			}
			if o.hasCur && o.cur.Height == h {
				sg := sigsOf(s, &fresh.Answer{Pulse: o.cur})
				if prev, ok := most[o.who]; !ok || countIn(sg, set) > countIn(prev, set) {
					most[o.who] = sg
				}
			}
		}
		var line []string
		for i := range s.anchors {
			if sg, ok := most[i]; ok {
				line = append(line, fmt.Sprintf("%s:[%s]", s.names[i], s.label(sg)))
			}
		}
		s.t.Logf("pulse height %d, counted by set [%s]: first served complete at %v; most signatures of a current pulse per anchor %s", h, s.label(set), first.Round(time.Millisecond), strings.Join(line, " "))
	}
}

func (s *replaceStand) served(h uint64) bool {
	return slices.ContainsFunc(s.obs, func(o observation) bool {
		_, ok := s.counted(&o.pulse)
		return ok && o.code == http.StatusOK && o.pulse.Height == h
	})
}

func countIn(sg, set []int) int {
	n := 0
	for _, x := range sg {
		if slices.Contains(set, x) {
			n++
		}
	}
	return n
}

type oldPulse struct {
	o   observation
	age int64
}

func (s *replaceStand) verify(t *testing.T, changes []uint64) {
	t.Helper()
	events := s.clockEvents()
	logged := func(at time.Duration) bool {
		return slices.ContainsFunc(events, func(e time.Duration) bool { return e > at-clockMatch && e < at+clockMatch })
	}
	miscounted, artifacts, bad := 0, 0, 0
	worst := map[int]int64{}
	var olds []oldPulse
	rounds := map[int][]observation{}
	last := 0
	for _, o := range s.obs {
		rounds[o.round] = append(rounds[o.round], o)
		last = max(last, o.round)
		if o.code == http.StatusOK && o.undecoded {
			if bad++; bad <= 5 {
				t.Errorf("%s answered /fresh 200 at %v with a body that does not decode", s.names[o.who], o.at.Round(time.Millisecond))
			}
			continue
		}
		if o.code == http.StatusOK {
			pt, ok := s.counted(&o.pulse)
			if !ok {
				if miscounted++; miscounted <= 5 {
					t.Errorf("%s served at %v a pulse at height %d signed by [%s] that the set [%s] of that height does not count", s.names[o.who], o.at.Round(time.Millisecond), o.pulse.Height, s.label(sigsOf(s, &fresh.Answer{Pulse: o.pulse})), s.label(s.setAt(o.pulse.Height)))
				}
				continue
			}
			age := int64(o.clock) - int64(pt)
			worst[o.who] = max(worst[o.who], age)
			if age > int64(2*replacePulse/time.Second) {
				olds = append(olds, oldPulse{o, age})
			}
			continue
		}
		if !s.member(o.who, o.at) {
			continue
		}
		if o.clockBad && logged(o.at) {
			artifacts++
			continue
		}
		if bad++; bad <= 5 {
			t.Errorf("%s, a member of the set, answered /fresh %d at %v (the stand's clock flag down: %v, an anchor logged it: %v)", s.names[o.who], o.code, o.at.Round(time.Millisecond), o.clockBad, logged(o.at))
		}
	}
	if miscounted > 5 || bad > 5 {
		t.Errorf("%d answers not counted by the set of their height, %d failed answers of members in all", miscounted, bad)
	}
	for _, r := range changes {
		for h := r; h <= r+2; h++ {
			if !s.served(h) {
				t.Errorf("no anchor served a pulse at height %d (block %d changed the set) that the set of that height counts", h, r)
			}
		}
	}
	lag := int64(clientLag / time.Second)
	skipped, worstBest := 0, int64(-1)
	var flagged []string
	gapFrom, gap, gapAt := time.Duration(-1), time.Duration(0), time.Duration(0)
	var end time.Duration
	for r := range last + 1 {
		obs := rounds[r]
		if len(obs) == 0 {
			continue
		}
		at := obs[0].at
		end = at
		if slices.ContainsFunc(obs, func(o observation) bool { return o.clockBad }) {
			skipped++
			flagged = append(flagged, at.Round(100*time.Millisecond).String())
			if !logged(at) {
				t.Errorf("monitor round %d at %v saw the stand's clock flag down, but no anchor logged its clock as not synchronized within %v", r, at.Round(time.Millisecond), clockMatch)
			}
			continue
		}
		best := int64(-1)
		for _, o := range obs {
			if o.code != http.StatusOK || !s.member(o.who, o.at) {
				continue
			}
			if pt, ok := s.counted(&o.pulse); ok {
				if age := int64(o.clock) - int64(pt); best < 0 || age < best {
					best = age
				}
			}
		}
		if best < 0 {
			worstBest = 1 << 40
		} else {
			worstBest = max(worstBest, best)
		}
		switch {
		case best >= 0 && best <= lag && gapFrom >= 0:
			if d := at - gapFrom; d > gap {
				gap, gapAt = d, gapFrom
			}
			gapFrom = -1
		case (best < 0 || best > lag) && gapFrom < 0:
			gapFrom = at
		}
	}
	if gapFrom >= 0 && end-gapFrom > gap {
		gap, gapAt = end-gapFrom, gapFrom
	}
	if gap >= clientRetry {
		t.Errorf("from %v for %v no member of the set served a counted pulse at most %d s old: a client round and its retry %v later would both fail", gapAt.Round(time.Millisecond), gap.Round(time.Millisecond), lag, clientRetry)
	}
	slices.SortFunc(olds, func(a, b oldPulse) int { return int(b.age - a.age) })
	for _, x := range olds[:min(len(olds), 5)] {
		var ages []string
		for _, sg := range x.o.pulse.Sigs {
			if w := s.who(sg.Anchor); w >= 0 {
				ages = append(ages, fmt.Sprintf("%s %d s", s.names[w], int64(x.o.clock)-int64(sg.Time)))
			}
		}
		t.Logf("old pulse: %s at %v served height %d, %d s old; its signatures by age: %s", s.names[x.o.who], x.o.at.Round(time.Millisecond), x.o.pulse.Height, x.age, strings.Join(ages, ", "))
	}
	var ev []string
	for _, e := range events {
		ev = append(ev, e.Round(100*time.Millisecond).String())
	}
	t.Logf("%d observations in %d monitor rounds; %d rounds skipped for the stand's clock flag (at %s; anchors logged it at %s), %d failed answers of members put down to it; the oldest best pulse of a round %d s, the longest stretch without a counted pulse at most %d s old %v; %d answers older than %v; the oldest counted pulse per anchor (s): %s",
		len(s.obs), last+1, skipped, strings.Join(flagged, " "), strings.Join(ev, " "), artifacts, worstBest, lag, gap.Round(time.Millisecond), len(olds), 2*replacePulse, s.ages(worst))
}

func (s *replaceStand) clockEvents() []time.Duration {
	var out []time.Duration
	for _, a := range s.anchors {
		b, _ := os.ReadFile(filepath.Join(a.home, "anchor.log"))
		for _, l := range strings.Split(string(b), "\n") {
			if !strings.Contains(l, "the clock is not synchronized") {
				continue
			}
			open, end := strings.IndexByte(l, '['), strings.IndexByte(l, ']')
			if open < 0 || end < open {
				continue
			}
			at, err := time.ParseInLocation("2006-01-02|15:04:05.000", l[open+1:end], time.Local)
			if err == nil {
				out = append(out, at.Sub(s.began))
			}
		}
	}
	slices.Sort(out)
	return out
}

func (s *replaceStand) ages(m map[int]int64) string {
	var out []string
	for i := range s.anchors {
		if a, ok := m[i]; ok {
			out = append(out, fmt.Sprintf("%s %d", s.names[i], a))
		}
	}
	return strings.Join(out, ", ")
}

func (s *replaceStand) client(dir string, first int) (*watched, func()) {
	a := s.anchors[first]
	light := config.Default().Light
	light.TrustHeight, light.TrustHash, light.Snapshot = 1, s.blockHash(a, 1), false
	ctx, cancel := context.WithCancel(context.Background())
	w, done := watch(s.t, ctx, Params{Genesis: s.gfile, Dir: dir, Anchors: []config.Anchor{{URL: a.url(), Reflect: a.at(a.sv), Relay: a.at(relayPort)}},
		RelayPort: relayPort, Light: light, Freshness: config.Freshness{TTL: config.Duration(clientTTL), Slack: config.Duration(12 * time.Second),
			Timeout: config.Duration(clientTimeout), Lag: config.Duration(clientLag), Window: config.Duration(time.Minute), PPM: 100, LogEvery: config.Duration(time.Minute)}})
	var once sync.Once
	stop := func() {
		once.Do(func() {
			cancel()
			<-done
		})
	}
	s.t.Cleanup(stop)
	return w, stop
}

func waitFreshClient(t *testing.T, w *watched, what string, within time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	for !w.fresh.Load() {
		if time.Since(start) > within {
			t.Fatalf("%s: not fresh within %v", what, within)
		}
		time.Sleep(100 * time.Millisecond)
	}
	return time.Since(start)
}

var inBlock = regexp.MustCompile(`in block (\d+)`)

func blockOf(t *testing.T, out string) uint64 {
	t.Helper()
	m := inBlock.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no block in %q", out)
	}
	h, err := strconv.ParseUint(m[1], 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

type replaceStep struct {
	remove, add []int
	cli         bool
}

func runReplacement(t *testing.T, n int, genesisSet []int, steps []replaceStep) {
	if testing.Short() {
		t.Skip("runs CometBFT anchors")
	}
	s := newReplaceStand(t, n)
	s.addressedGenesis(genesisSet...)
	for _, i := range genesisSet {
		s.quiet(s.anchors[i])
		s.start(s.anchors[i])
	}
	first := genesisSet[0]
	s.source = first
	s.waitHeight(s.anchors[first], 1, 60*time.Second)
	s.freshAll(60*time.Second, genesisSet...)
	s.submit(first, s.grant())
	if slices.ContainsFunc(steps, func(st replaceStep) bool { return st.cli }) {
		s.initCLI()
		cfg := cmtcfg.DefaultConfig()
		cfg.SetRoot(s.anchors[first].home)
		s.must("chain", "init", "-genesis", cfg.GenesisFile(), "-rpc", s.anchors[first].url())
	}
	live, stopLive := s.client(t.TempDir(), first)
	sleepDir := t.TempDir()
	sleeper, stopSleeper := s.client(sleepDir, first)
	waitFreshClient(t, live, "the live client before the change", 60*time.Second)
	waitFreshClient(t, sleeper, "the sleeping client before the change", 60*time.Second)
	stopSleeper()
	s.began = time.Now()
	s.setMembers(genesisSet)
	watchOn, watchOff := s.monitor()
	watchOn(genesisSet...)
	time.Sleep(2 * replacePulse)
	current := slices.Clone(genesisSet)
	var changes []uint64
	for k, st := range steps {
		specs := map[int]string{}
		for _, i := range st.add {
			specs[i] = s.initJoin(s.anchors[i], s.anchors[current[0]])
			s.serveQuiet(s.anchors[i])
		}
		survivor := current[slices.IndexFunc(current, func(i int) bool { return !slices.Contains(st.remove, i) })]
		head := s.anchors[survivor]
		next := slices.DeleteFunc(slices.Clone(current), func(i int) bool { return slices.Contains(st.remove, i) })
		next = append(next, st.add...)
		slices.Sort(next)
		var r uint64
		sent := time.Since(s.began)
		switch {
		case st.cli && len(st.add) == 1 && len(st.remove) == 0:
			watchOn(st.add...)
			r = blockOf(t, s.must("anchor", "add", specs[st.add[0]], "-key", "owner", "-wait", "2m"))
		case st.cli && len(st.remove) == 1 && len(st.add) == 0:
			r = blockOf(t, s.must("anchor", "remove", s.anchors[st.remove[0]].anchor.Validator, "-key", "owner"))
		case st.cli:
			t.Fatalf("the CLI makes one change at a time: %+v", st)
		default:
			tx := s.replacement(st.remove, st.add)
			s.introduce(tx, current...)
			for _, i := range st.add {
				s.ready(i, head, 120*time.Second)
			}
			watchOn(st.add...)
			time.Sleep(2 * replacePulse)
			sent = time.Since(s.began)
			r = uint64(s.submit(survivor, tx))
		}
		s.setMembers(next)
		changes = append(changes, r)
		t.Logf("step %d: removed [%s], added [%s] in block %d (sent at %v, committed by %v); the set from height %d is [%s]", k+1, s.label(st.remove), s.label(st.add), r, sent.Round(time.Millisecond), time.Since(s.began).Round(time.Millisecond), r+1, s.label(next))
		for _, i := range st.remove {
			s.exited(i, 60*time.Second)
			t.Logf("%s exited at %v", s.names[i], time.Since(s.began).Round(time.Millisecond))
		}
		watchOff(st.remove...)
		s.waitHeight(head, int64(r)+2, 60*time.Second)
		if got := s.validatorsAt(r + 2); !slices.Equal(got, next) {
			t.Fatalf("the validators after block %d are [%s], want [%s]", r, s.label(got), s.label(next))
		}
		current = next
		time.Sleep(3 * replacePulse)
	}
	time.Sleep(replaceAfter)
	sleeper, stopSleeper = s.client(sleepDir, first)
	woke := waitFreshClient(t, sleeper, "the sleeping client after the change", 2*clientTTL)
	stopSleeper()
	time.Sleep(replacePulse)
	s.stopMonitor()
	stopLive()
	last := changes[len(changes)-1]
	for _, i := range current {
		deadline := time.Now().Add(30 * time.Second)
		for {
			code, a, err := s.ask(i, false)
			if a != nil {
				if _, ok := s.counted(&a.Pulse); ok && a.Pulse.Height >= last+2 {
					break
				}
			}
			if time.Now().After(deadline) {
				h := uint64(0)
				if a != nil {
					h = a.Pulse.Height
				}
				t.Errorf("%s after the change: /fresh %d %v, a pulse at %d, not one the set counts at or above %d", s.names[i], code, err, h, last+2)
				break
			}
			time.Sleep(300 * time.Millisecond)
		}
	}
	top := uint64(s.height(s.anchors[current[0]]))
	s.heights(max(changes[0], 2)-1, top)
	s.verify(t, changes)
	t.Logf("changes in blocks %v, head %d; the live client went stale %d times (fresh at the end %v); the sleeping client fresh %v after it woke",
		changes, top, live.stale.Load(), live.fresh.Load(), woke.Round(time.Millisecond))
	if live.stale.Load() != 0 || !live.fresh.Load() {
		t.Errorf("the live client went stale %d times, fresh at the end %v", live.stale.Load(), live.fresh.Load())
	}
}

func TestPulseThroughAReplacementOfOneOfTwo(t *testing.T) {
	runReplacement(t, 3, []int{0, 1}, []replaceStep{{remove: []int{1}, add: []int{2}}})
}

func TestPulseThroughAReplacementOfTwoOfThree(t *testing.T) {
	runReplacement(t, 5, []int{0, 1, 2}, []replaceStep{{remove: []int{1, 2}, add: []int{3, 4}}})
}

func TestPulseThroughAReplacementOfTwoOfThreeOneByOne(t *testing.T) {
	runReplacement(t, 5, []int{0, 1, 2}, []replaceStep{{remove: []int{1}, add: []int{3}}, {remove: []int{2}, add: []int{4}}})
}

func TestPulseThroughAReplacementByTheCLI(t *testing.T) {
	runReplacement(t, 3, []int{0, 1}, []replaceStep{{add: []int{2}, cli: true}, {remove: []int{1}, cli: true}})
}

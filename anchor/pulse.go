package anchor

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cometbft/cometbft/crypto"
	"github.com/cometbft/cometbft/privval"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	"github.com/cometbft/cometbft/store"
	cmttypes "github.com/cometbft/cometbft/types"

	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

const (
	PulseClockFile = "pulse_clock"
	stepPrecommit  = 3
	leaseAhead     = 1
	maxPeerAnswer  = 1 << 18
	gatherTries    = 5
	gatherPause    = 200 * time.Millisecond
)

var (
	ErrPulseClock = errors.New("anchor: the pulse clock file is malformed")
	ErrNoPulse    = errors.New("anchor: no pulse signed yet")
	ErrUnsynced   = errors.New("anchor: the clock is not synchronized")
	ErrStalePulse = errors.New("anchor: the pulse is stale by the anchor's clock")
)

type mono struct {
	mu    sync.Mutex
	path  string
	last  uint64
	lease uint64
}

func openMono(path string) (*mono, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return &mono{path: path}, nil
	}
	if err != nil {
		return nil, err
	}
	if len(b) != 8 {
		return nil, ErrPulseClock
	}
	lease := binary.BigEndian.Uint64(b)
	if lease < leaseAhead {
		return nil, ErrPulseClock
	}
	return &mono{path: path, last: lease - leaseAhead, lease: lease}, nil
}

func (m *mono) at(now time.Time) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := max(uint64(max(now.Unix(), 0)), m.last)
	if t >= m.lease {
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], t+leaseAhead)
		if err := writeFile(m.path, b[:]); err != nil {
			return 0, err
		}
		m.lease = t + leaseAhead
	}
	m.last = t
	return t, nil
}

type signGate struct {
	mu sync.Mutex
	pv *privval.FilePV
}

func (g *signGate) GetPubKey() (crypto.PubKey, error) {
	return g.pv.GetPubKey()
}

func (g *signGate) SignVote(chainID string, vote *cmtproto.Vote) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.pv.SignVote(chainID, vote)
}

func (g *signGate) SignProposal(chainID string, proposal *cmtproto.Proposal) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.pv.SignProposal(chainID, proposal)
}

func (g *signGate) lastSigned() int64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.pv.LastSignState.Height
}

func (g *signGate) before(height int64, at func() (uint64, error)) (uint64, bool, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	s := g.pv.LastSignState
	if s.Height > height+1 || s.Height == height+1 && (s.Step >= stepPrecommit || s.Round > 0) {
		return 0, false, nil
	}
	t, err := at()
	return t, err == nil, err
}

type headSource interface {
	Height() int64
	Hash(height int64) ([32]byte, bool)
}

type asker interface {
	Ask(ctx context.Context, req []byte) ([]byte, error)
}

type peerHTTP struct {
	url    string
	client *http.Client
}

func (h *peerHTTP) Ask(ctx context.Context, req []byte) ([]byte, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, h.url+"/fresh", bytes.NewReader(req))
	if err != nil {
		return nil, err
	}
	r.Header.Set("Content-Type", "application/cbor")
	res, err := h.client.Do(r)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, ErrNoPulse
	}
	return io.ReadAll(io.LimitReader(res.Body, maxPeerAnswer))
}

type signedPulse struct {
	pulse    fresh.Pulse
	digest   [32]byte
	time     uint64
	complete bool
}

type pulser struct {
	chainID  []byte
	key      sig.PrivateKey
	id       op.KeyID
	gate     *signGate
	clock    *mono
	now      func() time.Time
	head     headSource
	held     func(time.Time) bool
	halted   func(int64) bool
	syncing  func() bool
	synced   func() bool
	cur      atomic.Pointer[signedPulse]
	whole    atomic.Pointer[signedPulse]
	kick     chan struct{}
	peers    atomic.Pointer[[]asker]
	keys     func(height uint64) ([]fresh.Anchor, bool)
	stale    uint64
	mu       sync.Mutex
	at       uint64
	atHash   [32]byte
	peerSigs map[op.KeyID]fresh.Signed
}

func (p *pulser) step() error {
	if p.syncing() || !p.synced() {
		return nil
	}
	h := p.head.Height()
	hash, ok := p.head.Hash(h)
	if h < 1 || !ok {
		return nil
	}
	if p.halted(h + 1) {
		return nil
	}
	if p.keys != nil {
		if _, ok := p.keys(uint64(h)); !ok {
			return nil
		}
	}
	now := p.now()
	if p.held(now) {
		return nil
	}
	t, ok, err := p.gate.before(h, func() (uint64, error) { return p.clock.at(p.now()) })
	if err != nil || !ok {
		return err
	}
	s, err := p.key.Sign(rand.Reader, fresh.AppendPulseMessage(nil, p.chainID, uint64(h), &hash, t))
	if err != nil {
		return err
	}
	p.keep(uint64(h), hash, fresh.Signed{Anchor: p.id, Time: t, Sig: s})
	return nil
}

func (p *pulser) keep(height uint64, hash [32]byte, sigs ...fresh.Signed) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if height < p.at || height == p.at && hash != p.atHash {
		return
	}
	if height > p.at {
		p.at, p.atHash, p.peerSigs = height, hash, map[op.KeyID]fresh.Signed{}
	}
	for _, s := range sigs {
		if old, ok := p.peerSigs[s.Anchor]; ok && s.Time > old.Time || !ok && len(p.peerSigs) < fresh.MaxSigners {
			p.peerSigs[s.Anchor] = s
		}
	}
	sp := &signedPulse{pulse: fresh.Pulse{Height: p.at, Hash: p.atHash, Sigs: make([]fresh.Signed, 0, len(p.peerSigs))}}
	for _, s := range p.peerSigs {
		sp.pulse.Sigs = append(sp.pulse.Sigs, s)
	}
	slices.SortFunc(sp.pulse.Sigs, func(a, b fresh.Signed) int { return bytes.Compare(a.Anchor[:], b.Anchor[:]) })
	sp.digest = sp.pulse.Digest()
	sp.time, sp.complete = p.pulseTime(&sp.pulse), p.complete(&sp.pulse)
	p.cur.Store(sp)
	if sp.complete {
		p.whole.Store(sp)
	}
}

func (p *pulser) complete(pulse *fresh.Pulse) bool {
	if p.keys == nil {
		return true
	}
	keys, ok := p.keys(pulse.Height)
	if !ok {
		return false
	}
	n := 0
	for _, s := range pulse.Sigs {
		if slices.ContainsFunc(keys, func(k fresh.Anchor) bool { return k.ID == s.Anchor }) {
			n++
		}
	}
	return 3*n > 2*len(keys)
}

func (p *pulser) pulseTime(pulse *fresh.Pulse) uint64 {
	n := 1
	var keys []fresh.Anchor
	if p.keys != nil {
		var ok bool
		if keys, ok = p.keys(pulse.Height); !ok {
			return 0
		}
		n = len(keys)
	}
	times := make([]uint64, 0, len(pulse.Sigs))
	for _, s := range pulse.Sigs {
		if p.keys == nil || slices.ContainsFunc(keys, func(k fresh.Anchor) bool { return k.ID == s.Anchor }) {
			times = append(times, s.Time)
		}
	}
	slices.SortFunc(times, func(a, b uint64) int { return cmp.Compare(b, a) })
	for i, t := range times {
		if 3*(i+1) > 2*n {
			return t
		}
	}
	return 0
}

func (p *pulser) serving() *signedPulse {
	if sp := p.cur.Load(); sp != nil && sp.complete {
		return sp
	}
	if w := p.whole.Load(); w != nil {
		return w
	}
	return p.cur.Load()
}

func (p *pulser) gather(ctx context.Context, timeout time.Duration) {
	peers := p.peerList()
	if len(peers) == 0 {
		return
	}
	h := p.head.Height()
	hash, ok := p.head.Hash(h)
	if h < 1 || !ok {
		return
	}
	keys, ok := p.keys(uint64(h))
	if !ok {
		return
	}
	var wg sync.WaitGroup
	for _, e := range peers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var nonce fresh.Nonce
			if _, err := rand.Read(nonce[:]); err != nil {
				return
			}
			actx, cancel := context.WithTimeout(ctx, timeout)
			b, err := e.Ask(actx, fresh.AppendPeerRequest(nil, &nonce))
			cancel()
			if err != nil {
				return
			}
			a, err := fresh.DecodeAnswer(b)
			if err != nil || a.Pulse.Height != uint64(h) || a.Pulse.Hash != hash {
				return
			}
			var msg []byte
			var good []fresh.Signed
			for _, s := range a.Pulse.Sigs {
				j := slices.IndexFunc(keys, func(k fresh.Anchor) bool { return k.ID == s.Anchor })
				if j < 0 || s.Anchor == p.id {
					continue
				}
				msg = fresh.AppendPulseMessage(msg[:0], p.chainID, a.Pulse.Height, &a.Pulse.Hash, s.Time)
				if keys[j].Key.Verify(msg, &s.Sig) {
					good = append(good, s)
				}
			}
			p.keep(uint64(h), hash, good...)
		}()
	}
	wg.Wait()
}

func (p *pulser) answer(nonce *fresh.Nonce, peer bool) ([]byte, error) {
	if !p.synced() {
		return nil, ErrUnsynced
	}
	sp := p.serving()
	if peer {
		sp = p.cur.Load()
	}
	if sp == nil {
		return nil, ErrNoPulse
	}
	c, err := p.clock.at(p.now())
	if err != nil {
		return nil, err
	}
	if !peer && sp.time+p.stale < c {
		return nil, ErrStalePulse
	}
	s, err := p.key.Sign(rand.Reader, fresh.AppendAnswerMessage(nil, p.chainID, nonce, &sp.digest, c))
	if err != nil {
		return nil, err
	}
	a := fresh.Answer{Anchor: p.id, Pulse: sp.pulse, Clock: c, Sig: s}
	return a.Append(nil), nil
}

func (p *pulser) run(stop <-chan struct{}, period time.Duration, fail func(error)) {
	t := time.NewTicker(period)
	defer t.Stop()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		<-stop
		cancel()
	}()
	for {
		if err := p.step(); err != nil {
			fail(err)
		}
		for try := 0; try < gatherTries; try++ {
			p.gather(ctx, period/2)
			if sp := p.cur.Load(); sp == nil || sp.complete || len(p.peerList()) == 0 {
				break
			}
			select {
			case <-stop:
				return
			case <-time.After(gatherPause):
			}
		}
		select {
		case <-stop:
			return
		case <-t.C:
		case <-p.kick:
		}
	}
}

func (p *pulser) poke() {
	select {
	case p.kick <- struct{}{}:
	default:
	}
}

type blockHead struct {
	s *store.BlockStore
}

func (b blockHead) Height() int64 {
	return b.s.Height()
}

func (b blockHead) Hash(height int64) ([32]byte, bool) {
	var h [32]byte
	m := b.s.LoadBlockMeta(height)
	if m == nil || len(m.BlockID.Hash) != 32 {
		return h, false
	}
	copy(h[:], m.BlockID.Hash)
	return h, true
}

type clockLog interface {
	Info(string, ...any)
	Error(string, ...any)
}

func clockWatch(read func() (bool, error), log clockLog) func() bool {
	var mu sync.Mutex
	var last time.Time
	var was, known bool
	return func() bool {
		mu.Lock()
		defer mu.Unlock()
		ok, err := read()
		if err != nil {
			if time.Since(last) > time.Minute {
				last = time.Now()
				log.Error("cannot read the clock's synchronization state; no pulse is signed", "err", err)
			}
			return ok
		}
		switch {
		case known && ok == was:
		case ok && known:
			log.Info("the clock is synchronized again; pulses resume")
		case !ok:
			log.Error("the clock is not synchronized; no pulse is signed and freshness requests get 503")
		}
		was, known = ok, true
		return ok
	}
}

func poolHashes(txs cmttypes.Txs) map[[32]byte]struct{} {
	m := make(map[[32]byte]struct{}, len(txs))
	for _, tx := range txs {
		m[sha256.Sum256(tx)] = struct{}{}
	}
	return m
}

func (p *pulser) peerList() []asker {
	if l := p.peers.Load(); l != nil {
		return *l
	}
	return nil
}

func (p *pulser) setPeers(peers []asker) {
	p.peers.Store(&peers)
}

package anchor

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io/fs"
	"os"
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
)

var (
	ErrPulseClock = errors.New("anchor: the pulse clock file is malformed")
	ErrNoPulse    = errors.New("anchor: no pulse signed yet")
	ErrUnsynced   = errors.New("anchor: the clock is not synchronized")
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

type signedPulse struct {
	pulse  fresh.Pulse
	digest [32]byte
}

type pulser struct {
	chainID []byte
	key     sig.PrivateKey
	id      op.KeyID
	gate    *signGate
	clock   *mono
	now     func() time.Time
	head    headSource
	held    func(time.Time) bool
	halted  func(int64) bool
	syncing func() bool
	synced  func() bool
	cur     atomic.Pointer[signedPulse]
	kick    chan struct{}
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
	sp := &signedPulse{pulse: fresh.Pulse{Height: uint64(h), Hash: hash, Sigs: []fresh.Signed{{Anchor: p.id, Time: t, Sig: s}}}}
	sp.digest = sp.pulse.Digest()
	p.cur.Store(sp)
	return nil
}

func (p *pulser) answer(nonce *fresh.Nonce) ([]byte, error) {
	if !p.synced() {
		return nil, ErrUnsynced
	}
	sp := p.cur.Load()
	if sp == nil {
		return nil, ErrNoPulse
	}
	c, err := p.clock.at(p.now())
	if err != nil {
		return nil, err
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
	for {
		if err := p.step(); err != nil {
			fail(err)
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

func clockWatch(maxErr time.Duration, log interface{ Error(string, ...any) }) func() bool {
	var mu sync.Mutex
	var last time.Time
	return func() bool {
		ok, err := clockSynced(maxErr)
		if err != nil {
			mu.Lock()
			if time.Since(last) > time.Minute {
				last = time.Now()
				log.Error("cannot read the clock's synchronization state; no pulse is signed", "err", err)
			}
			mu.Unlock()
		}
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

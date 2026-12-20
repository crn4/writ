package anchor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	abci "github.com/cometbft/cometbft/abci/types"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	cmttypes "github.com/cometbft/cometbft/types"

	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/regenfile"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/state"
)

var Version = "writ-anchor/1 rules " + strconv.FormatUint(fold.Rules, 10)

const (
	codespace = "writ"
	codeError = 1
)

var (
	ErrNotStarted = errors.New("anchor: the chain is not initialized")
	ErrChainID    = errors.New("anchor: the CometBFT chain id differs from the genesis")
	ErrTime       = errors.New("anchor: the block time is before 1970 or differs from the genesis")
	ErrValidators = errors.New("anchor: the CometBFT validators differ from the anchors of the genesis")
	ErrHeight     = errors.New("anchor: the block height does not follow the last one")
	ErrHalted     = errors.New("anchor: the block is above the halt height")
	ErrStarted    = errors.New("anchor: the chain is already initialized")
	ErrAppVersion = errors.New("anchor: the CometBFT application version differs from the state's")
	ErrRules      = errors.New("anchor: the chain runs rules this release does not implement; update writ-anchor")
)

type App struct {
	abci.BaseApplication
	cfg        Config
	proposal   int64
	store      *Store
	pin        *JoinTrust
	blocks     blockStore
	checked    atomic.Int64
	rebuilding atomic.Bool
	mismatched atomic.Bool
	rebuilds   sync.WaitGroup
	onRetain   func(old, newest int64, took time.Duration, err error)
	onBytes    func(old, held, budget int64)
	own        []byte
	verify     fold.Verifier
	s          *state.State
	chain      *fold.Chain
	height     int64
	time       uint64
	hash       [32]byte
	skipped    []Skipped
	snaps      snapshots
	onBlock    func(time.Time)
	pace       func(time.Duration)
	committed  func()
	update     int64
	guard      *guard
	guards     bool
	dueAt      atomic.Uint64
	sets       atomic.Pointer[pulseSets]
	prevSet    []fresh.Anchor
	prevVals   []op.ValidatorKey
	prevEnds   []op.Endpoint
	peers      []configPeer
	allow      atomic.Pointer[allowlist]
	intros     introductions
	headAt     atomic.Uint64
	recheck    bool
	errs       []error
	keep       [][]byte
	clock      func() time.Time
	view       atomic.Pointer[directory]
	chainApp   uint64
	fatal      chan error
}

func New(v fold.Verifier, cfg Config) (*App, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	sp := cfg.snapshotParams()
	store, err := OpenStore(cfg.Dir, cfg.SnapshotKeep, &sp)
	if err != nil {
		return nil, err
	}
	pin, err := loadTrust(cfg.Dir)
	if err != nil {
		return nil, err
	}
	a := &App{cfg: cfg, store: store, pin: pin, verify: v, clock: time.Now, guard: newGuard(), fatal: make(chan error, 1)}
	a.snaps.p = cfg.snapshotParams()
	if err := a.loadSnapshot(); err != nil {
		return nil, err
	}
	if a.pin != nil && a.s == nil {
		return nil, ErrJoinUnfinished
	}
	if a.s != nil && a.s.Version(a.time) > fold.Rules {
		return nil, rulesError(a.s.Control(), a.time)
	}
	if a.s != nil {
		a.chain = fold.NewChain(a.s, v, a.time)
		a.update = a.height
	}
	a.publish()
	a.mark()
	return a, nil
}

func (a *App) publish() {
	if a.chain != nil {
		a.view.Store(buildDirectory(a.s, a.chain, a.view.Load()))
	}
}

func (a *App) Skipped() []Skipped { return a.skipped }

func (a *App) halted(height int64) bool { return a.cfg.HaltHeight > 0 && height > a.cfg.HaltHeight }

func (a *App) initResponse(req *abci.RequestInitChain) (*abci.ResponseInitChain, error) {
	c := a.s.Control()
	if req.ConsensusParams.GetVersion().GetApp() != c.AppVersion {
		return nil, ErrAppVersion
	}
	a.chainApp = c.AppVersion
	return &abci.ResponseInitChain{AppHash: slices.Clone(a.hash[:]),
		ConsensusParams: &cmtproto.ConsensusParams{Version: &cmtproto.VersionParams{App: c.AppVersion}}}, nil
}

func (a *App) Info(context.Context, *abci.RequestInfo) (*abci.ResponseInfo, error) {
	r := &abci.ResponseInfo{Version: Version, LastBlockHeight: a.height}
	if a.s != nil {
		r.AppVersion = a.chainApp
	}
	if a.height > 0 {
		r.LastBlockAppHash = slices.Clone(a.hash[:])
	}
	return r, nil
}

func (a *App) InitChain(_ context.Context, req *abci.RequestInitChain) (*abci.ResponseInitChain, error) {
	if a.chain != nil {
		return nil, ErrStarted
	}
	if rs, ok := regenfile.ParseGenesis(req.AppStateBytes); ok {
		t, err := seconds(req.Time)
		if err != nil {
			return nil, ErrTime
		}
		if err := a.initRegenesis(rs, req.ChainId, req.InitialHeight, t); err != nil {
			return nil, err
		}
		if !sameValidators(req.Validators, a.s.Control().Anchors) {
			a.s, a.chain, a.height, a.time, a.hash = nil, nil, 0, 0, [32]byte{}
			return nil, ErrValidators
		}
		a.mark()
		return a.initResponse(req)
	}
	g, err := genesis.Parse(req.AppStateBytes)
	if err != nil {
		return nil, err
	}
	if g.ChainID != req.ChainId {
		return nil, ErrChainID
	}
	if t, err := seconds(req.Time); err != nil || t != g.Time {
		return nil, ErrTime
	}
	if req.InitialHeight < 1 {
		return nil, ErrHeight
	}
	s, err := g.State()
	if err != nil {
		return nil, err
	}
	if !sameValidators(req.Validators, s.Control().Anchors) {
		return nil, ErrValidators
	}
	if err := a.snaps.setGenesis(&g); err != nil {
		return nil, err
	}
	a.s, a.chain, a.height, a.time = s, fold.NewChain(s, a.verify, g.Time), req.InitialHeight-1, g.Time
	a.hash = s.AppHash()
	a.snaps.triedAt = g.Time
	a.mark()
	return a.initResponse(req)
}

func (a *App) CheckTx(_ context.Context, req *abci.RequestCheckTx) (*abci.ResponseCheckTx, error) {
	if a.chain == nil {
		return nil, ErrNotStarted
	}
	if uncheckedTxs {
		return &abci.ResponseCheckTx{}, nil
	}
	if req.Type == abci.CheckTxType_Recheck && a.recheck {
		a.chain.ResetPool()
		a.recheck = false
	}
	clock := a.clock()
	now, err := seconds(clock)
	if err != nil {
		return nil, err
	}
	notAfter, err := uint64(0), error(ErrRules)
	if a.chain.Implemented(now) {
		notAfter, err = a.chain.CheckAt(req.Tx, now, 2*a.cfg.ClockError)
	}
	if err != nil {
		if req.Type == abci.CheckTxType_Recheck {
			a.guard.drop(req.Tx)
		}
		return &abci.ResponseCheckTx{Code: codeError, Codespace: codespace, Log: err.Error()}, nil
	}
	if req.Type == abci.CheckTxType_New && a.guards {
		a.guard.add(req.Tx, clock, notAfter)
	}
	return &abci.ResponseCheckTx{}, nil
}

func (a *App) PrepareProposal(_ context.Context, req *abci.RequestPrepareProposal) (*abci.ResponsePrepareProposal, error) {
	if a.chain == nil {
		return nil, ErrNotStarted
	}
	if a.halted(req.Height) {
		return &abci.ResponsePrepareProposal{}, nil
	}
	t, err := seconds(req.Time)
	if err != nil {
		return nil, err
	}
	if t <= a.time || a.asleep(req.Time) || a.unknownRules(t) != nil {
		return &abci.ResponsePrepareProposal{}, nil
	}
	limit := req.MaxTxBytes
	if a.proposal > 0 {
		limit = min(limit, a.proposal)
	}
	txs := fit(req.Txs, limit)
	if uncheckedTxs {
		return &abci.ResponsePrepareProposal{Txs: txs}, nil
	}
	for len(txs) > 0 {
		errs := a.errsFor(len(txs))
		if err := a.chain.Propose(txs, t, errs); err != nil {
			return nil, err
		}
		a.keep = a.keep[:0]
		for i, tx := range txs {
			if errs[i] == nil {
				a.keep = append(a.keep, tx)
			}
		}
		if len(a.keep) == len(txs) {
			break
		}
		txs = slices.Clone(a.keep)
	}
	return &abci.ResponsePrepareProposal{Txs: txs}, nil
}

func (a *App) ProcessProposal(_ context.Context, req *abci.RequestProcessProposal) (*abci.ResponseProcessProposal, error) {
	if a.chain == nil {
		return nil, ErrNotStarted
	}
	reject := &abci.ResponseProcessProposal{Status: abci.ResponseProcessProposal_REJECT}
	if a.halted(req.Height) {
		return reject, nil
	}
	if req.Time.After(a.clock().Add(time.Duration(a.cfg.TimeTolerance) * time.Second)) {
		return reject, nil
	}
	t, err := seconds(req.Time)
	if err != nil || a.unknownRules(t) != nil {
		return reject, nil
	}
	if len(req.Txs) > 0 && (t <= a.time || a.asleep(req.Time)) {
		return reject, nil
	}
	if uncheckedTxs {
		return &abci.ResponseProcessProposal{Status: abci.ResponseProcessProposal_ACCEPT}, nil
	}
	errs := a.errsFor(len(req.Txs))
	if err := a.chain.Propose(req.Txs, t, errs); err != nil {
		return reject, nil
	}
	for _, err := range errs {
		if err != nil {
			return reject, nil
		}
	}
	return &abci.ResponseProcessProposal{Status: abci.ResponseProcessProposal_ACCEPT}, nil
}

func (a *App) FinalizeBlock(_ context.Context, req *abci.RequestFinalizeBlock) (*abci.ResponseFinalizeBlock, error) {
	if a.chain == nil {
		return nil, ErrNotStarted
	}
	if req.Height != a.height+1 {
		return nil, ErrHeight
	}
	if a.pin != nil && req.Height == a.pin.Height && !bytes.Equal(req.Hash, a.pin.Hash[:]) {
		select {
		case a.fatal <- ErrTrustFork:
		default:
		}
		return nil, ErrTrustFork
	}
	if a.halted(req.Height) {
		return nil, ErrHalted
	}
	t, err := seconds(req.Time)
	if err != nil {
		return nil, err
	}
	if err := a.unknownRules(t); err != nil {
		return nil, err
	}
	before := a.s.Control().Anchors
	errs := a.errsFor(len(req.Txs))
	h, err := a.chain.Finalize(req.Txs, t, errs)
	if err != nil {
		return nil, err
	}
	a.height, a.time, a.hash, a.recheck = req.Height, t, h, true
	if a.pin != nil && req.Height == a.pin.Height && (anchorIn(before, a.own) || anchorIn(a.s.Control().Anchors, a.own)) {
		select {
		case a.fatal <- ErrJoinOwnKey:
		default:
		}
		return nil, ErrJoinOwnKey
	}
	for _, tx := range req.Txs {
		a.guard.drop(tx)
	}
	a.snaps.before = before
	a.prevSet = freshOf(a.s, before)
	a.prevVals = validatorsOf(before)
	a.prevEnds = endpointsOf(before)
	a.snaps.record(uint64(req.Height), t, req.Txs, errs)
	updates := validatorUpdates(before, a.s.Control().Anchors)
	if len(updates) > 0 {
		a.update = req.Height
	}
	if a.onBlock != nil && len(req.Txs) > 0 {
		a.onBlock(req.Time)
	}
	results := make([]*abci.ExecTxResult, len(req.Txs))
	for i, err := range errs {
		results[i] = &abci.ExecTxResult{}
		if err != nil {
			results[i].Code, results[i].Codespace, results[i].Log = codeError, codespace, err.Error()
		}
	}
	return &abci.ResponseFinalizeBlock{
		TxResults:        results,
		ValidatorUpdates: updates,
		AppHash:          slices.Clone(a.hash[:]),
	}, nil
}

func (a *App) Commit(context.Context, *abci.RequestCommit) (*abci.ResponseCommit, error) {
	if a.chain == nil {
		return nil, ErrNotStarted
	}
	a.count()
	if a.snaps.due(&a.cfg, a.time, a.update == a.height) {
		a.snapshot()
	}
	a.publish()
	a.mark()
	if a.pace != nil {
		a.pace(a.nextBlock(a.clock()))
	}
	if a.committed != nil {
		a.committed()
	}
	return &abci.ResponseCommit{RetainHeight: a.retainHeight()}, nil
}

const farFuture = uint64(1 << 62)

func (a *App) asleep(block time.Time) bool {
	return block.Before(a.clock().Add(-time.Duration(a.cfg.WakeBound) * time.Second))
}

func (a *App) due() uint64 {
	if a.update > 0 && a.height < a.update+2 || a.cfg.HaltHeight > a.height {
		return 0
	}
	return a.deadline()
}

func (a *App) deadline() uint64 {
	renew := a.time + a.cfg.RenewalSeconds
	if renew < a.time {
		renew = ^uint64(0)
	}
	d := min(a.chain.Table().ValidUntil(), renew)
	if c := a.s.Control(); c.At > a.time {
		d = min(d, c.At)
	}
	return d
}

func (a *App) mark() {
	if a.chain == nil {
		a.markPeers(nil, nil)
		return
	}
	curEnds := endpointsOf(a.s.Control().Anchors)
	prevEnds := a.prevEnds
	if a.prevVals == nil {
		prevEnds = curEnds
	}
	a.markPeers(prevEnds, curEnds)
	a.dueAt.Store(a.deadline())
	a.headAt.Store(a.time)
	cur, err := anchortls.Anchors(a.s)
	if err != nil {
		return
	}
	prev := a.prevSet
	if prev == nil {
		prev = cur
	}
	curVals := validatorsOf(a.s.Control().Anchors)
	prevVals := a.prevVals
	if prevVals == nil {
		prevVals = curVals
	}
	a.sets.Store(&pulseSets{height: uint64(a.height), prev: prev, cur: cur, prevVals: prevVals, curVals: curVals})
}

type pulseSets struct {
	height            uint64
	prev, cur         []fresh.Anchor
	prevVals, curVals []op.ValidatorKey
}

func validatorsOf(set []state.Anchor) []op.ValidatorKey {
	out := make([]op.ValidatorKey, len(set))
	for i, a := range set {
		out[i] = a.Validator
	}
	return out
}

func (a *App) validatorIn(v op.ValidatorKey) bool {
	s := a.sets.Load()
	if s == nil {
		return true
	}
	return slices.Contains(s.prevVals, v) || slices.Contains(s.curVals, v)
}

func (a *App) keysAt(h uint64) ([]fresh.Anchor, bool) {
	s := a.sets.Load()
	switch {
	case s == nil:
		return nil, false
	case h == s.height:
		return s.prev, true
	case h == s.height+1:
		return s.cur, true
	}
	return nil, false
}

func (a *App) peerKeys() []fresh.Anchor {
	s := a.sets.Load()
	if s == nil {
		return nil
	}
	out := slices.Clone(s.cur)
	for _, k := range s.prev {
		if !slices.ContainsFunc(out, func(x fresh.Anchor) bool { return x.ID == k.ID }) {
			out = append(out, k)
		}
	}
	return out
}

func freshOf(s *state.State, set []state.Anchor) []fresh.Anchor {
	out := make([]fresh.Anchor, 0, len(set))
	for _, a := range set {
		k := s.Key(a.Freshness)
		p, err := sig.ParsePublicKey(k.Alg, k.Raw())
		if err != nil {
			return nil
		}
		out = append(out, fresh.Anchor{ID: k.ID, Key: p})
	}
	return out
}

func (a *App) heldWith(now time.Time, reap func() cmttypes.Txs) bool {
	x := time.Duration(a.cfg.GuardSeconds) * time.Second
	if a.guard.old(now, x) {
		in := poolHashes(reap())
		a.guard.keep(now, x, func(h [32]byte) bool { _, ok := in[h]; return ok })
	}
	return a.held(now)
}

func (a *App) held(now time.Time) bool {
	x := time.Duration(a.cfg.GuardSeconds) * time.Second
	if a.guard.stuck(now, x) {
		return true
	}
	due, head := a.dueAt.Load(), a.headAt.Load()
	return due > 0 && head < due && due < farFuture && now.Unix() >= int64(due)+a.cfg.GuardSeconds
}

func (a *App) nextBlock(now time.Time) time.Duration {
	if a.chain == nil {
		return time.Millisecond
	}
	due := min(a.due(), farFuture)
	return max(time.Millisecond, time.Unix(int64(due), 0).Sub(now))
}

func (a *App) VerifyVoteExtension(_ context.Context, req *abci.RequestVerifyVoteExtension) (*abci.ResponseVerifyVoteExtension, error) {
	if len(req.VoteExtension) > 0 {
		return &abci.ResponseVerifyVoteExtension{Status: abci.ResponseVerifyVoteExtension_REJECT}, nil
	}
	return &abci.ResponseVerifyVoteExtension{Status: abci.ResponseVerifyVoteExtension_ACCEPT}, nil
}

func (a *App) errsFor(n int) []error {
	if cap(a.errs) < n {
		a.errs = make([]error, n)
	}
	a.errs = a.errs[:n]
	clear(a.errs)
	return a.errs
}

func seconds(t time.Time) (uint64, error) {
	if t.Unix() <= 0 {
		return 0, ErrTime
	}
	return uint64(t.Unix()), nil
}

func fit(txs [][]byte, max int64) [][]byte {
	var size int64
	out := make([][]byte, 0, len(txs))
	for _, tx := range txs {
		n := cmttypes.ComputeProtoSizeForTxs([]cmttypes.Tx{tx})
		if size+n > max {
			continue
		}
		size += n
		out = append(out, tx)
	}
	return out
}

func sameValidators(vs []abci.ValidatorUpdate, anchors []state.Anchor) bool {
	if len(vs) != len(anchors) {
		return false
	}
	for i, v := range vs {
		key := v.PubKey.GetEd25519()
		if v.Power != 1 || len(key) != len(op.ValidatorKey{}) {
			return false
		}
		if slices.ContainsFunc(vs[i+1:], func(w abci.ValidatorUpdate) bool { return bytes.Equal(w.PubKey.GetEd25519(), key) }) {
			return false
		}
		if !slices.ContainsFunc(anchors, func(a state.Anchor) bool { return bytes.Equal(a.Validator[:], key) }) {
			return false
		}
	}
	return true
}

func validatorUpdates(before, after []state.Anchor) []abci.ValidatorUpdate {
	var out []abci.ValidatorUpdate
	has := func(set []state.Anchor, v op.ValidatorKey) bool {
		return slices.ContainsFunc(set, func(a state.Anchor) bool { return a.Validator == v })
	}
	for _, a := range before {
		if !has(after, a.Validator) {
			out = append(out, abci.Ed25519ValidatorUpdate(a.Validator[:], 0))
		}
	}
	for _, a := range after {
		if !has(before, a.Validator) {
			out = append(out, abci.Ed25519ValidatorUpdate(a.Validator[:], 1))
		}
	}
	slices.SortFunc(out, func(x, y abci.ValidatorUpdate) int {
		return bytes.Compare(x.PubKey.GetEd25519(), y.PubKey.GetEd25519())
	})
	return out
}

func (a *App) Fatal() <-chan error { return a.fatal }

func (a *App) unknownRules(t uint64) error {
	if a.chain.Implemented(t) {
		return nil
	}
	err := rulesError(a.s.Control(), t)
	select {
	case a.fatal <- err:
	default:
	}
	return err
}

func rulesError(c state.Control, t uint64) error {
	if c.At != 0 && t >= c.At {
		return fmt.Errorf("%w: rules %d from %s", ErrRules, c.Next, time.Unix(int64(c.At), 0).UTC().Format(time.RFC3339))
	}
	return fmt.Errorf("%w: rules %d", ErrRules, c.Version(t))
}

func anchorIn(set []state.Anchor, key []byte) bool {
	return len(key) != 0 && slices.ContainsFunc(set, func(a state.Anchor) bool { return bytes.Equal(a.Validator[:], key) })
}

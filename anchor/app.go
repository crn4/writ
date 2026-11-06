package anchor

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"time"

	abci "github.com/cometbft/cometbft/abci/types"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	cmttypes "github.com/cometbft/cometbft/types"

	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/regenfile"
	"github.com/crn4/writ/state"
)

const (
	Version   = "writ-anchor/1"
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
)

type App struct {
	abci.BaseApplication
	cfg     Config
	store   *Store
	verify  fold.Verifier
	s       *state.State
	chain   *fold.Chain
	height  int64
	time    uint64
	hash    [32]byte
	oldest  int64
	marks   []Mark
	skipped []int64
	restore *restoring
	onBlock func(time.Time)
	recheck bool
	errs    []error
	keep    [][]byte
	clock   func() time.Time
	view    atomic.Pointer[directory]
}

func New(v fold.Verifier, cfg Config) (*App, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	store, err := OpenStore(cfg.Dir, cfg.SnapshotKeep, cfg.ChunkBytes)
	if err != nil {
		return nil, err
	}
	a := &App{cfg: cfg, store: store, verify: v, clock: time.Now}
	sv, s, skipped, err := store.Latest()
	if err != nil {
		return nil, err
	}
	a.skipped = skipped
	if sv != nil {
		a.s, a.chain, a.height, a.time, a.hash = s, fold.NewChain(s, v, sv.Time), sv.Height, sv.Time, sv.AppHash
		a.marks = slices.Clone(sv.Marks)
	}
	if err := a.findOldest(); err != nil {
		return nil, err
	}
	a.publish()
	return a, nil
}

func (a *App) publish() {
	if a.chain != nil {
		a.view.Store(buildDirectory(a.s, a.chain, a.view.Load()))
	}
}

func (a *App) Skipped() []int64 { return a.skipped }

func (a *App) findOldest() error {
	heights, err := a.store.Heights()
	if err != nil {
		return err
	}
	a.oldest = 0
	if len(heights) > 0 {
		a.oldest = heights[0]
	}
	return nil
}

func (a *App) Chain() *fold.Chain { return a.chain }

func (a *App) halted(height int64) bool { return a.cfg.HaltHeight > 0 && height > a.cfg.HaltHeight }

func (a *App) initResponse() *abci.ResponseInitChain {
	return &abci.ResponseInitChain{AppHash: slices.Clone(a.hash[:]),
		ConsensusParams: &cmtproto.ConsensusParams{Version: &cmtproto.VersionParams{App: a.s.Control().AppVersion}}}
}

func (a *App) Info(context.Context, *abci.RequestInfo) (*abci.ResponseInfo, error) {
	r := &abci.ResponseInfo{Version: Version, LastBlockHeight: a.height}
	if a.s != nil {
		r.AppVersion = a.s.Control().AppVersion
	}
	if a.height > 0 {
		r.LastBlockAppHash = slices.Clone(a.hash[:])
	}
	return r, nil
}

func (a *App) Query(context.Context, *abci.RequestQuery) (*abci.ResponseQuery, error) {
	return &abci.ResponseQuery{Code: codeError, Codespace: codespace, Log: "anchor: no queries"}, nil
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
		return a.initResponse(), nil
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
	a.s, a.chain, a.height, a.time = s, fold.NewChain(s, a.verify, g.Time), req.InitialHeight-1, g.Time
	a.hash = s.AppHash()
	return a.initResponse(), nil
}

func (a *App) CheckTx(_ context.Context, req *abci.RequestCheckTx) (*abci.ResponseCheckTx, error) {
	if a.chain == nil {
		return nil, ErrNotStarted
	}
	if req.Type == abci.CheckTxType_Recheck && a.recheck {
		a.chain.ResetPool()
		a.recheck = false
	}
	if err := a.chain.Check(req.Tx); err != nil {
		return &abci.ResponseCheckTx{Code: codeError, Codespace: codespace, Log: err.Error()}, nil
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
	txs := fit(req.Txs, req.MaxTxBytes)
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
	if err != nil {
		return reject, nil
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
	if a.halted(req.Height) {
		return nil, ErrHalted
	}
	t, err := seconds(req.Time)
	if err != nil {
		return nil, err
	}
	before := a.s.Control().Anchors
	errs := a.errsFor(len(req.Txs))
	h, err := a.chain.Finalize(req.Txs, t, errs)
	if err != nil {
		return nil, err
	}
	a.height, a.time, a.hash, a.recheck = req.Height, t, h, true
	if a.onBlock != nil {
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
		ValidatorUpdates: validatorUpdates(before, a.s.Control().Anchors),
		AppHash:          slices.Clone(a.hash[:]),
	}, nil
}

func (a *App) Commit(context.Context, *abci.RequestCommit) (*abci.ResponseCommit, error) {
	if a.chain == nil {
		return nil, ErrNotStarted
	}
	if a.height > 0 && a.height%a.cfg.SnapshotInterval == 0 {
		if n := len(a.marks); n == 0 || a.marks[n-1].Height < a.height {
			a.marks = append(a.marks, Mark{a.height, a.time})
		}
		a.retainHeight()
		if err := a.store.Save(a.height, a.time, a.marks, a.s, a.cfg.ChunkLog); err != nil {
			return nil, err
		}
		if err := a.findOldest(); err != nil {
			return nil, err
		}
	}
	a.publish()
	return &abci.ResponseCommit{RetainHeight: a.retainHeight()}, nil
}

func (a *App) retainHeight() int64 {
	if a.cfg.RetainSeconds == 0 || a.oldest == 0 || a.time < a.cfg.RetainSeconds {
		return 0
	}
	cut := a.time - a.cfg.RetainSeconds
	n := 0
	for n+1 < len(a.marks) && a.marks[n+1].Time <= cut {
		n++
	}
	a.marks = a.marks[n:]
	if len(a.marks) == 0 || a.marks[0].Time > cut {
		return 0
	}
	return min(a.oldest, a.marks[0].Height)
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

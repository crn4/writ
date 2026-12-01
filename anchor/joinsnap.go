package anchor

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	cmtcfg "github.com/cometbft/cometbft/config"
	cmtstate "github.com/cometbft/cometbft/proto/tendermint/state"
	rpchttp "github.com/cometbft/cometbft/rpc/client/http"
	sm "github.com/cometbft/cometbft/state"
	"github.com/cometbft/cometbft/store"
	"github.com/cometbft/cometbft/types"
	"github.com/cometbft/cometbft/version"

	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/internal/osfile"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/snapshot"
	"github.com/crn4/writ/snapstart"
	"github.com/crn4/writ/state"
)

const trustFile = "trust.json"

var (
	ErrJoinTrust      = errors.New("anchor: -trust takes HEIGHT:HASH of a block above 1, as writ chain sync prints it")
	ErrJoinSnapshot   = errors.New("anchor: no anchor of -pulse-peers gave a snapshot below the trusted block that checks out; a trusted block older than every snapshot the anchors keep needs a recent one from writ chain sync")
	ErrJoinOwnKey     = errors.New("anchor: this validator key is an anchor of the snapshot; an anchor is never restored from its keys")
	ErrJoinSets       = errors.New("anchor: the blocks or validator sets an anchor gave do not match the signed headers")
	ErrTrustFork      = errors.New("anchor: the chain's block at the trusted height is not the trusted block; set up a new home")
	ErrTrustAhead     = errors.New("anchor: the trusted block is above the head of the anchor asked, or not served; take HEIGHT:HASH from writ chain sync again")
	ErrTrustHash      = errors.New("anchor: the anchor's block at the trusted height has another hash: another chain, or a mistyped -trust")
	ErrJoinSource     = errors.New("anchor: the anchor that gave the snapshot is not an anchor of it")
	ErrJoinPriorities = errors.New("anchor: another anchor gives other validator sets or proposer priorities around the snapshot")
	ErrJoinUnfinished = errors.New("anchor: writ-anchor init -join did not finish in this home; set it up anew from its keys")
)

type JoinTrust struct {
	Height int64
	Hash   [32]byte
}

func ParseJoinTrust(s string) (JoinTrust, error) {
	var t JoinTrust
	hs, hash, ok := strings.Cut(s, ":")
	h, err := strconv.ParseInt(hs, 10, 64)
	if !ok || err != nil || h < 2 || len(hash) != 2*len(t.Hash) {
		return t, ErrJoinTrust
	}
	if _, err := hex.Decode(t.Hash[:], []byte(hash)); err != nil {
		return t, ErrJoinTrust
	}
	t.Height = h
	return t, nil
}

type JoinFrom struct {
	Trust       JoinTrust
	Timeout     time.Duration
	MaxSnapshot uint64
	Threads     int
}

type joined struct {
	checked  *snapstart.Checked
	state    sm.State
	commit   *types.Commit
	compared int
}

type Joined struct {
	Height    int64
	Compared  int
	Others    int
	ListsDone bool
}

func JoinFromSnapshot(ctx context.Context, home string, g *genesis.Genesis, j *JoinFrom) (Joined, error) {
	if j.Trust.Height < 2 {
		return Joined{}, ErrJoinTrust
	}
	if j.Timeout <= 0 || j.MaxSnapshot == 0 {
		return Joined{}, ErrConfig
	}
	nc, err := LoadNodeConfig(home)
	if err != nil {
		return Joined{}, err
	}
	cfg := cmtcfg.DefaultConfig()
	cfg.SetRoot(home)
	if err := unused(home, cfg); err != nil {
		return Joined{}, err
	}
	h, err := joinSnapshot(ctx, home, cfg, &nc, g, j)
	if err != nil {
		return Joined{}, errors.Join(err, discardJoin(home, cfg, &nc))
	}
	return h, nil
}

func joinSnapshot(ctx context.Context, home string, cfg *cmtcfg.Config, nc *NodeConfig, g *genesis.Genesis, j *JoinFrom) (Joined, error) {
	doc, err := types.GenesisDocFromFile(cfg.GenesisFile())
	if err != nil {
		return Joined{}, err
	}
	if err := ownCometParams(doc.ConsensusParams); err != nil {
		return Joined{}, err
	}
	own, err := validatorKey(cfg)
	if err != nil {
		return Joined{}, err
	}
	var jn *joined
	var errs []error
	var source []op.KeyID
	from := -1
	for i, url := range nc.PulsePeers {
		late := anchortls.NewLate([]byte(g.ChainID), time.Now)
		jn, err = joinFrom(ctx, url, late, g, doc, own, j)
		if err == nil {
			from, source = i, late.Bound()
			break
		}
		errs = append(errs, fmt.Errorf("%s: %w", url, err))
		if ctx.Err() != nil || errors.Is(err, ErrJoinOwnKey) || errors.Is(err, ErrRules) {
			break
		}
	}
	if from < 0 {
		return Joined{}, errors.Join(append([]error{ErrJoinSnapshot}, errs...)...)
	}
	keys, err := snapshotKeys(jn.checked.Result)
	if err != nil {
		return Joined{}, err
	}
	set := jn.checked.Result.State.Control().Anchors
	if jn.compared, err = crossCheck(pulseTargets(nc.PulsePeers, buildAllowlist(nil, nil, endpointsOf(set)), nodeID{}), from, source, func(url string) (bool, op.KeyID, error) {
		return sameSets(ctx, url, keys, []byte(g.ChainID), jn, j.Timeout)
	}); err != nil {
		return Joined{}, err
	}
	if err := ctx.Err(); err != nil {
		return Joined{}, err
	}
	done := !slices.ContainsFunc(set, func(a state.Anchor) bool { return a.Endpoint.Port == 0 })
	if err := install(cfg, nc, jn, j.Trust, done); err != nil {
		return Joined{}, err
	}
	st, others := jn.checked.Result.State, 0
	for _, a := range set {
		if !slices.Contains(source, st.Key(a.Freshness).ID) {
			others++
		}
	}
	return Joined{Height: jn.state.LastBlockHeight, Compared: jn.compared, Others: others, ListsDone: done}, nil
}

func joinFrom(ctx context.Context, url string, late *anchortls.Late, g *genesis.Genesis, doc *types.GenesisDoc, own []byte, j *JoinFrom) (*joined, error) {
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: late.Config()},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	src, err := snapstart.NewHTTPBlocks(url, client, j.Timeout, int64(j.MaxSnapshot))
	if err != nil {
		return nil, err
	}
	if err := trusted(ctx, src, j.Trust); err != nil {
		return nil, err
	}
	c, err := snapstart.Fetch(ctx, src, g, uint64(j.Trust.Height), j.MaxSnapshot, j.Threads)
	if err != nil {
		return nil, err
	}
	keys, err := snapshotKeys(c.Result)
	if err != nil {
		return nil, err
	}
	if err := late.Settle(keys); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrJoinSource, err)
	}
	for cur := c.Result.AnchorsPrev.Cursor(); cur.Next(); {
		if v := cur.Anchor().Validator; bytes.Equal(v[:], own) {
			return nil, ErrJoinOwnKey
		}
	}
	for _, a := range c.Result.State.Control().Anchors {
		if bytes.Equal(a.Validator[:], own) {
			return nil, ErrJoinOwnKey
		}
	}
	if t := uint64(c.At.Header.Time.Seconds); c.Result.State.Version(t) > fold.Rules {
		return nil, rulesError(c.Result.State.Control(), t)
	}
	rc, err := rpchttp.NewWithClient(url, "/websocket", client)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, j.Timeout)
	defer cancel()
	h := int64(c.Height)
	var blocks [2]*types.Block
	for i := range blocks {
		at := h + int64(i)
		res, err := rc.Block(ctx, &at)
		if err != nil {
			return nil, err
		}
		if res.Block == nil || res.Block.Height != at {
			return nil, ErrJoinSets
		}
		blocks[i] = res.Block
	}
	atHash, ok := c.At.Header.Hash()
	nextHash, ok2 := c.Next.Header.Hash()
	if !ok || !ok2 {
		return nil, ErrJoinSets
	}
	var sets [3]*types.ValidatorSet
	for i := range sets {
		if sets[i], err = validatorsAt(ctx, rc, h+int64(i)); err != nil {
			return nil, err
		}
	}
	if err := checkJoin(doc, h, [2][32]byte{atHash, nextHash}, blocks, sets); err != nil {
		return nil, err
	}
	st := joinState(doc, h, blocks, sets)
	return &joined{checked: c, state: st, commit: blocks[1].LastCommit}, nil
}

func checkJoin(doc *types.GenesisDoc, h int64, signed [2][32]byte, blocks [2]*types.Block, sets [3]*types.ValidatorSet) error {
	for i, b := range blocks {
		if b == nil || b.Height != h+int64(i) || !bytes.Equal(b.Hash(), signed[i][:]) {
			return ErrJoinSets
		}
	}
	next := &blocks[1].Header
	switch {
	case !bytes.Equal(sets[0].Hash(), blocks[0].ValidatorsHash),
		!bytes.Equal(sets[1].Hash(), next.ValidatorsHash),
		!bytes.Equal(sets[2].Hash(), next.NextValidatorsHash),
		!bytes.Equal(doc.ConsensusParams.Hash(), next.ConsensusHash),
		next.Version.App != doc.ConsensusParams.Version.App,
		blocks[1].LastCommit == nil,
		!bytes.Equal(blocks[1].LastCommit.Hash(), next.LastCommitHash):
		return ErrJoinSets
	}
	if err := sets[0].VerifyCommitLight(doc.ChainID, blocks[1].LastBlockID, h, blocks[1].LastCommit); err != nil {
		return fmt.Errorf("%w: %w", ErrJoinSets, err)
	}
	return nil
}

func joinState(doc *types.GenesisDoc, h int64, blocks [2]*types.Block, sets [3]*types.ValidatorSet) sm.State {
	next := &blocks[1].Header
	initial := doc.InitialHeight
	if initial == 0 {
		initial = 1
	}
	return sm.State{
		Version:                          cmtstate.Version{Consensus: next.Version, Software: version.TMCoreSemVer},
		ChainID:                          doc.ChainID,
		InitialHeight:                    initial,
		LastBlockHeight:                  h,
		LastBlockID:                      blocks[1].LastBlockID,
		LastBlockTime:                    blocks[0].Time,
		LastValidators:                   sets[0],
		Validators:                       sets[1],
		NextValidators:                   sets[2],
		LastHeightValidatorsChanged:      h + 2,
		ConsensusParams:                  *doc.ConsensusParams,
		LastHeightConsensusParamsChanged: h + 1,
		LastResultsHash:                  next.LastResultsHash,
		AppHash:                          next.AppHash,
	}
}

func crossCheck(urls []string, from int, source []op.KeyID, same func(url string) (bool, op.KeyID, error)) (int, error) {
	counted := slices.Clone(source)
	n := 0
	for i, url := range urls {
		if i == from {
			continue
		}
		ok, key, err := same(url)
		if err != nil {
			continue
		}
		if !ok {
			return n, fmt.Errorf("%w: %s and %s disagree", ErrJoinPriorities, urls[from], url)
		}
		if !slices.Contains(counted, key) {
			counted = append(counted, key)
			n++
		}
	}
	return n, nil
}

func sameSets(ctx context.Context, url string, keys []fresh.Anchor, chainID []byte, jn *joined, timeout time.Duration) (bool, op.KeyID, error) {
	var bound atomic.Pointer[op.KeyID]
	tc := anchortls.Client(chainID, func() ([]fresh.Anchor, error) { return keys, nil }, time.Now)
	verify := tc.VerifyConnection
	tc.VerifyConnection = func(cs tls.ConnectionState) error {
		if err := verify(cs); err != nil {
			return err
		}
		b, err := anchortls.Bound(cs.PeerCertificates[0])
		bound.Store(&b.Anchor)
		return err
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: tc},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	rc, err := rpchttp.NewWithClient(url, "/websocket", client)
	if err != nil {
		return false, op.KeyID{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	h := jn.state.LastBlockHeight
	for i, set := range []*types.ValidatorSet{jn.state.LastValidators, jn.state.Validators, jn.state.NextValidators} {
		other, err := validatorsAt(ctx, rc, h+int64(i))
		if err != nil {
			return false, op.KeyID{}, err
		}
		key := bound.Load()
		if key == nil {
			return false, op.KeyID{}, anchortls.ErrCert
		}
		if !sameSet(set, other) {
			return false, *key, nil
		}
	}
	return true, *bound.Load(), nil
}

func sameSet(a, b *types.ValidatorSet) bool {
	if len(a.Validators) != len(b.Validators) {
		return false
	}
	for i, v := range a.Validators {
		w := b.Validators[i]
		if !bytes.Equal(v.Address, w.Address) || !v.PubKey.Equals(w.PubKey) || v.VotingPower != w.VotingPower || v.ProposerPriority != w.ProposerPriority {
			return false
		}
	}
	return true
}

func validatorsAt(ctx context.Context, rc *rpchttp.HTTP, h int64) (*types.ValidatorSet, error) {
	var vals []*types.Validator
	per := 100
	for page := 1; ; page++ {
		res, err := rc.Validators(ctx, &h, &page, &per)
		if err != nil {
			return nil, err
		}
		if res.BlockHeight != h || len(res.Validators) == 0 {
			return nil, ErrJoinSets
		}
		vals = append(vals, res.Validators...)
		if len(vals) >= res.Total {
			break
		}
	}
	return types.ValidatorSetFromExistingValidators(vals)
}

func install(cfg *cmtcfg.Config, nc *NodeConfig, jn *joined, t JoinTrust, dropLists bool) error {
	if err := os.MkdirAll(nc.App.Dir, 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(struct {
		Height int64  `json:"height"`
		Hash   string `json:"hash"`
	}{t.Height, hex.EncodeToString(t.Hash[:])})
	if err != nil {
		return err
	}
	if err := osfile.WriteAtomic(filepath.Join(nc.App.Dir, trustFile), b, 0o600); err != nil {
		return err
	}
	if dropLists {
		nc.Peers, nc.PulsePeers = nil, nil
		if err := SaveNodeConfig(cfg.RootDir, nc); err != nil {
			return err
		}
	}
	sdb, err := cmtcfg.DefaultDBProvider(&cmtcfg.DBContext{ID: "state", Config: cfg})
	if err != nil {
		return err
	}
	defer sdb.Close()
	bdb, err := cmtcfg.DefaultDBProvider(&cmtcfg.DBContext{ID: "blockstore", Config: cfg})
	if err != nil {
		return err
	}
	defer bdb.Close()
	ss := sm.NewStore(sdb, sm.StoreOptions{DiscardABCIResponses: cfg.Storage.DiscardABCIResponses})
	bs := store.NewBlockStore(bdb)
	if !bs.IsEmpty() {
		return ErrUsed
	}
	if st, err := ss.Load(); err != nil || !st.IsEmpty() {
		return errors.Join(ErrUsed, err)
	}
	if err := ss.Bootstrap(jn.state); err != nil {
		return err
	}
	if err := bs.SaveSeenCommit(jn.state.LastBlockHeight, jn.commit); err != nil {
		return err
	}
	if err := ss.SetOfflineStateSyncHeight(jn.state.LastBlockHeight); err != nil {
		return err
	}
	sp := nc.App.snapshotParams()
	snaps, err := OpenStore(nc.App.Dir, nc.App.SnapshotKeep, &sp)
	if err != nil {
		return err
	}
	if err := snaps.Save(jn.state.LastBlockHeight, jn.checked.File); err != nil {
		return err
	}
	return nil
}

func rearmOfflineSync(cfg *cmtcfg.Config) error {
	bdb, err := cmtcfg.DefaultDBProvider(&cmtcfg.DBContext{ID: "blockstore", Config: cfg})
	if err != nil {
		return err
	}
	empty := store.NewBlockStore(bdb).IsEmpty()
	if err := bdb.Close(); err != nil || !empty {
		return err
	}
	sdb, err := cmtcfg.DefaultDBProvider(&cmtcfg.DBContext{ID: "state", Config: cfg})
	if err != nil {
		return err
	}
	defer sdb.Close()
	ss := sm.NewStore(sdb, sm.StoreOptions{DiscardABCIResponses: cfg.Storage.DiscardABCIResponses})
	st, err := ss.Load()
	if err != nil || st.IsEmpty() || st.LastBlockHeight == 0 {
		return err
	}
	return ss.SetOfflineStateSyncHeight(st.LastBlockHeight)
}

func discardJoin(home string, cfg *cmtcfg.Config, nc *NodeConfig) error {
	var errs []error
	data := filepath.Dir(cfg.PrivValidatorStateFile())
	entries, err := os.ReadDir(data)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, err)
	}
	for _, e := range entries {
		if e.Name() != filepath.Base(cfg.PrivValidatorStateFile()) {
			errs = append(errs, os.RemoveAll(filepath.Join(data, e.Name())))
		}
	}
	errs = append(errs, os.RemoveAll(nc.App.Dir), os.Remove(cfg.GenesisFile()), os.Remove(filepath.Join(home, NodeFile)))
	return errors.Join(errs...)
}

func snapshotKeys(res *snapshot.Result) ([]fresh.Anchor, error) {
	cur, err := anchortls.Anchors(res.State)
	if err != nil {
		return nil, err
	}
	var prev []fresh.Anchor
	for c := res.AnchorsPrev.Cursor(); c.Next(); {
		k := c.Anchor().Freshness
		p, err := sig.ParsePublicKey(k.Alg, k.Bytes)
		if err != nil {
			return nil, err
		}
		prev = append(prev, fresh.Anchor{ID: k.ID(), Key: p})
	}
	return anchortls.With(cur, prev), nil
}

func trusted(ctx context.Context, src snapstart.Through, t JoinTrust) error {
	p, err := src.Through(ctx, t.Height-1, t.Height)
	if err != nil {
		if ctx.Err() != nil {
			return err
		}
		return fmt.Errorf("%w: %w", ErrTrustAhead, err)
	}
	if p.Last != t.Height || len(p.Blocks) == 0 || p.Blocks[len(p.Blocks)-1].Header.Height != t.Height {
		return ErrTrustAhead
	}
	if hash, ok := p.Blocks[len(p.Blocks)-1].Header.Hash(); !ok || hash != t.Hash {
		return ErrTrustHash
	}
	return nil
}

func loadTrust(dir string) (*JoinTrust, error) {
	b, err := os.ReadFile(filepath.Join(dir, trustFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var f struct {
		Height int64  `json:"height"`
		Hash   string `json:"hash"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrJoinTrust, trustFile, err)
	}
	t, err := ParseJoinTrust(strconv.FormatInt(f.Height, 10) + ":" + f.Hash)
	if err != nil {
		return nil, err
	}
	return &t, nil
}

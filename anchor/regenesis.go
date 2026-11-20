package anchor

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	dbm "github.com/cometbft/cometbft-db"
	abci "github.com/cometbft/cometbft/abci/types"
	cmtcfg "github.com/cometbft/cometbft/config"
	"github.com/cometbft/cometbft/crypto/ed25519"
	"github.com/cometbft/cometbft/privval"
	"github.com/cometbft/cometbft/store"
	"github.com/cometbft/cometbft/types"

	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/regen"
	"github.com/crn4/writ/regenfile"
	"github.com/crn4/writ/snapshot"
)

func (a *App) initRegenesis(rs *regenfile.Genesis, chainID string, initialHeight int64, t uint64) error {
	r, s, _, err := rs.Open()
	if err != nil {
		return err
	}
	if string(r.ChainID) != chainID {
		return ErrChainID
	}
	if t != r.GenesisTime {
		return ErrTime
	}
	if initialHeight != int64(r.Height)+1 {
		return ErrHeight
	}
	a.s, a.chain, a.height, a.time = s, fold.NewChain(s, a.verify, r.GenesisTime), int64(r.Height), r.GenesisTime
	a.snaps.off = true
	a.hash = s.AppHash()
	return nil
}

func ExportState(home string) (*regenfile.Export, error) {
	nc, err := LoadNodeConfig(home)
	if err != nil {
		return nil, err
	}
	cfg := nc.comet(home)
	db, err := dbm.NewDB("blockstore", dbm.BackendType(cfg.DBBackend), cfg.DBDir())
	if err != nil {
		return nil, err
	}
	defer db.Close()
	app, err := New(fold.Ed25519P256{}, nc.App)
	if err != nil {
		return nil, err
	}
	bs := store.NewBlockStore(db)
	ctx := context.Background()
	if app.chain == nil {
		doc, err := types.GenesisDocFromFile(cfg.GenesisFile())
		if err != nil {
			return nil, err
		}
		req := &abci.RequestInitChain{Time: doc.GenesisTime, ChainId: doc.ChainID, AppStateBytes: doc.AppState, InitialHeight: doc.InitialHeight}
		for _, v := range doc.Validators {
			req.Validators = append(req.Validators, abci.Ed25519ValidatorUpdate(v.PubKey.Bytes(), v.Power))
		}
		if _, err := app.InitChain(ctx, req); err != nil {
			return nil, err
		}
	}
	top := bs.Height()
	if top < app.height || top < 1 || bs.Base() > app.height+1 {
		return nil, regenfile.ErrExport
	}
	for h := app.height + 1; h <= top; h++ {
		b := bs.LoadBlock(h)
		if b == nil || !bytes.Equal(b.Header.AppHash, app.hash[:]) {
			return nil, regenfile.ErrExport
		}
		if _, err := app.FinalizeBlock(ctx, &abci.RequestFinalizeBlock{Txs: b.Txs.ToSliceOfBytes(), Time: b.Header.Time, Height: h, Hash: b.Hash()}); err != nil {
			return nil, err
		}
	}
	meta := bs.LoadBlockMeta(top)
	if meta == nil || len(meta.BlockID.Hash) != 32 || app.time == 0 {
		return nil, regenfile.ErrExport
	}
	e := &regenfile.Export{}
	copy(e.HeaderHash[:], meta.BlockID.Hash)
	var tk snapshot.Taker
	p := snapshot.DefaultParams()
	e.File = tk.File(app.s, uint64(top), app.time, p.ChunkLog, p.ChunkBytes)
	return e, nil
}

func RegenesisDoc(r *regen.Record, e *regenfile.Export) (*types.GenesisDoc, error) {
	if e.File.Height != r.Height || e.File.AppHash != r.AppHash || e.HeaderHash != r.HeaderHash {
		return nil, regenfile.ErrGenesis
	}
	state, err := json.Marshal(regenfile.Genesis{Record: r.Append(nil), State: e.File.Append(nil)})
	if err != nil {
		return nil, err
	}
	doc := &types.GenesisDoc{GenesisTime: time.Unix(int64(r.GenesisTime), 0).UTC(), ChainID: string(r.ChainID),
		InitialHeight: int64(r.Height) + 1, ConsensusParams: types.DefaultConsensusParams(), AppState: state}
	doc.ConsensusParams.Version.App = r.AppVersion
	for c := r.Anchors.Cursor(); c.Next(); {
		a := c.Anchor()
		pk := ed25519.PubKey(append([]byte(nil), a.Validator[:]...))
		doc.Validators = append(doc.Validators, types.GenesisValidator{Address: pk.Address(), PubKey: pk, Power: 1})
	}
	return doc, doc.ValidateAndComplete()
}

var ErrRegenesisHome = errors.New("anchor: a home does not fit the Regenesis record")

func (tn *Testnet) Regenesis(r *regen.Record, e *regenfile.Export) error {
	anchors, err := tn.Keys()
	if err != nil {
		return err
	}
	if len(anchors) != r.Anchors.Len() {
		return ErrRegenesisHome
	}
	for i, a := range anchors {
		cfg := cmtcfg.DefaultConfig()
		cfg.SetRoot(tn.Home(i))
		if pv := privval.LoadFilePV(cfg.PrivValidatorKeyFile(), cfg.PrivValidatorStateFile()); pv.LastSignState.Height != 0 {
			return fmt.Errorf("%w: %s has signed on a chain; start it with an empty signing state", ErrRegenesisHome, tn.Home(i))
		}
		pk, err := a.Freshness.PubKey()
		if err != nil {
			return err
		}
		found := false
		for c := r.Anchors.Cursor(); c.Next(); {
			o := c.Anchor()
			found = found || (hex.EncodeToString(o.Validator[:]) == a.Validator && o.Freshness.ID() == pk.ID())
		}
		if !found {
			return fmt.Errorf("%w: the keys of %s are not in the record", ErrRegenesisHome, tn.Home(i))
		}
	}
	doc, err := RegenesisDoc(r, e)
	if err != nil {
		return err
	}
	return tn.Write(doc)
}

func SameExport(home string, r *regen.Record) error {
	e, err := ExportState(home)
	if err != nil {
		return err
	}
	if e.File.Height != r.Height || e.File.AppHash != r.AppHash || e.HeaderHash != r.HeaderHash {
		return fmt.Errorf("%w: %s has another state at H", ErrRegenesisHome, home)
	}
	return nil
}

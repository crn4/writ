package anchor

import (
	"context"
	"crypto/sha256"
	"errors"

	abci "github.com/cometbft/cometbft/abci/types"

	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/snapshot"
)

const snapshotFormat = 1

type restoring struct {
	r      *snapshot.Restorer
	height int64
	hash   [sha256.Size]byte
}

func (a *App) ListSnapshots(context.Context, *abci.RequestListSnapshots) (*abci.ResponseListSnapshots, error) {
	res := &abci.ResponseListSnapshots{}
	for _, sv := range a.store.Kept() {
		meta := sv.Meta.Append(nil)
		sum := sha256.Sum256(meta)
		res.Snapshots = append(res.Snapshots, &abci.Snapshot{
			Height: uint64(sv.Height), Format: snapshotFormat, Chunks: uint32(len(sv.Chunks)), Hash: sum[:], Metadata: meta,
		})
	}
	return res, nil
}

func (a *App) LoadSnapshotChunk(_ context.Context, req *abci.RequestLoadSnapshotChunk) (*abci.ResponseLoadSnapshotChunk, error) {
	if req.Format != snapshotFormat || req.Height < 1 || req.Height > 1<<62 {
		return &abci.ResponseLoadSnapshotChunk{}, nil
	}
	sv := a.store.Get(int64(req.Height))
	if sv == nil || int(req.Chunk) >= len(sv.Chunks) {
		return &abci.ResponseLoadSnapshotChunk{}, nil
	}
	return &abci.ResponseLoadSnapshotChunk{Chunk: sv.Chunks[req.Chunk]}, nil
}

func (a *App) OfferSnapshot(_ context.Context, req *abci.RequestOfferSnapshot) (*abci.ResponseOfferSnapshot, error) {
	result := func(r abci.ResponseOfferSnapshot_Result) (*abci.ResponseOfferSnapshot, error) {
		return &abci.ResponseOfferSnapshot{Result: r}, nil
	}
	if a.chain != nil {
		return result(abci.ResponseOfferSnapshot_ABORT)
	}
	sn := req.Snapshot
	if sn == nil || sn.Format != snapshotFormat {
		return result(abci.ResponseOfferSnapshot_REJECT_FORMAT)
	}
	var hash [sha256.Size]byte
	if sn.Height < 1 || sn.Height > 1<<62 || len(req.AppHash) != len(hash) || len(sn.Hash) != len(hash) ||
		sha256.Sum256(sn.Metadata) != [sha256.Size]byte(sn.Hash) {
		return result(abci.ResponseOfferSnapshot_REJECT)
	}
	copy(hash[:], req.AppHash)
	m, err := snapshot.DecodeMeta(sn.Metadata)
	if err != nil || int(sn.Chunks) != len(m.Roots) {
		return result(abci.ResponseOfferSnapshot_REJECT)
	}
	r, err := snapshot.NewRestorer(m, hash)
	if err != nil {
		return result(abci.ResponseOfferSnapshot_REJECT)
	}
	a.restore = &restoring{r: r, height: int64(sn.Height), hash: hash}
	return result(abci.ResponseOfferSnapshot_ACCEPT)
}

func (a *App) ApplySnapshotChunk(_ context.Context, req *abci.RequestApplySnapshotChunk) (*abci.ResponseApplySnapshotChunk, error) {
	result := func(r abci.ResponseApplySnapshotChunk_Result) *abci.ResponseApplySnapshotChunk {
		return &abci.ResponseApplySnapshotChunk{Result: r}
	}
	rs := a.restore
	if rs == nil || a.chain != nil {
		return result(abci.ResponseApplySnapshotChunk_ABORT), nil
	}
	if err := rs.r.Apply(int(req.Index), req.Chunk); err != nil {
		if errors.Is(err, snapshot.ErrOrder) {
			return result(abci.ResponseApplySnapshotChunk_RETRY_SNAPSHOT), nil
		}
		res := result(abci.ResponseApplySnapshotChunk_RETRY)
		res.RefetchChunks, res.RejectSenders = []uint32{req.Index}, []string{req.Sender}
		return res, nil
	}
	if !rs.r.Done() {
		return result(abci.ResponseApplySnapshotChunk_ACCEPT), nil
	}
	a.restore = nil
	s, err := rs.r.Finish()
	if err != nil {
		return result(abci.ResponseApplySnapshotChunk_REJECT_SNAPSHOT), nil
	}
	if err := a.store.Save(rs.height, 0, nil, s, a.cfg.ChunkLog); err != nil {
		return nil, err
	}
	a.s, a.chain, a.height, a.time, a.hash = s, fold.NewChain(s, a.verify, 0), rs.height, 0, rs.hash
	return result(abci.ResponseApplySnapshotChunk_ACCEPT), a.findOldest()
}

package anchor

import (
	"testing"

	abci "github.com/cometbft/cometbft/abci/types"

	"github.com/crn4/writ/fold"
)

func newest(t *testing.T, a *App) *abci.Snapshot {
	t.Helper()
	res, err := a.ListSnapshots(ctx, &abci.RequestListSnapshots{})
	if err != nil || len(res.Snapshots) == 0 {
		t.Fatalf("snapshots: %v %v", res, err)
	}
	return res.Snapshots[len(res.Snapshots)-1]
}

func chunk(t *testing.T, a *App, sn *abci.Snapshot, i uint32) []byte {
	t.Helper()
	res, err := a.LoadSnapshotChunk(ctx, &abci.RequestLoadSnapshotChunk{Height: sn.Height, Format: sn.Format, Chunk: i})
	if err != nil || len(res.Chunk) == 0 {
		t.Fatalf("chunk %d: %v", i, err)
	}
	return res.Chunk
}

func TestStateSync(t *testing.T) {
	w := newNet(t, 4)
	w.blocks(5)
	sn := newest(t, w.app)
	if sn.Height != 4 || sn.Chunks < 2 {
		t.Fatalf("snapshot %d with %d chunks", sn.Height, sn.Chunks)
	}
	b := newApp(t, t.TempDir(), fold.Ed25519P256{})
	appHash := w.log[sn.Height-1].hash
	if r, _ := b.OfferSnapshot(ctx, &abci.RequestOfferSnapshot{Snapshot: sn, AppHash: appHash}); r.Result != abci.ResponseOfferSnapshot_ACCEPT {
		t.Fatalf("offer: %v", r)
	}
	for i := range sn.Chunks {
		c := chunk(t, w.app, sn, i)
		if i == 0 {
			bad := append([]byte(nil), c...)
			bad[len(bad)-1] ^= 1
			r, _ := b.ApplySnapshotChunk(ctx, &abci.RequestApplySnapshotChunk{Index: i, Chunk: bad, Sender: "liar"})
			if r.Result != abci.ResponseApplySnapshotChunk_RETRY || len(r.RefetchChunks) != 1 || r.RejectSenders[0] != "liar" {
				t.Fatalf("a forged chunk: %v", r)
			}
		}
		if r, _ := b.ApplySnapshotChunk(ctx, &abci.RequestApplySnapshotChunk{Index: i, Chunk: c, Sender: "peer"}); r.Result != abci.ResponseApplySnapshotChunk_ACCEPT {
			t.Fatalf("chunk %d: %v", i, r)
		}
	}
	info, _ := b.Info(ctx, &abci.RequestInfo{})
	if info.LastBlockHeight != 4 || string(info.LastBlockAppHash) != string(appHash) {
		t.Fatalf("info after state sync: %v", info)
	}
	if r, _ := b.OfferSnapshot(ctx, &abci.RequestOfferSnapshot{Snapshot: sn, AppHash: appHash}); r.Result != abci.ResponseOfferSnapshot_ABORT {
		t.Fatalf("offer after the restore: %v", r)
	}
	w.replayOn(b)
	if info, _ := newApp(t, b.cfg.Dir, fold.Ed25519P256{}).Info(ctx, &abci.RequestInfo{}); info.LastBlockHeight < 4 {
		t.Fatalf("the restored state was not kept: %v", info)
	}
}

func TestOfferSnapshotRefuses(t *testing.T) {
	w := newNet(t, 4)
	w.blocks(4)
	good := newest(t, w.app)
	appHash := w.log[good.Height-1].hash
	for _, c := range []struct {
		name string
		edit func(sn *abci.Snapshot, h []byte) ([]byte, *abci.Snapshot)
		want abci.ResponseOfferSnapshot_Result
	}{
		{"format", func(sn *abci.Snapshot, h []byte) ([]byte, *abci.Snapshot) { sn.Format = 2; return h, sn }, abci.ResponseOfferSnapshot_REJECT_FORMAT},
		{"nil", func(sn *abci.Snapshot, h []byte) ([]byte, *abci.Snapshot) { return h, nil }, abci.ResponseOfferSnapshot_REJECT_FORMAT},
		{"other app hash", func(sn *abci.Snapshot, h []byte) ([]byte, *abci.Snapshot) {
			return w.log[0].hash, sn
		}, abci.ResponseOfferSnapshot_REJECT},
		{"short app hash", func(sn *abci.Snapshot, h []byte) ([]byte, *abci.Snapshot) { return h[:5], sn }, abci.ResponseOfferSnapshot_REJECT},
		{"short hash", func(sn *abci.Snapshot, h []byte) ([]byte, *abci.Snapshot) { sn.Hash = sn.Hash[:3]; return h, sn }, abci.ResponseOfferSnapshot_REJECT},
		{"metadata", func(sn *abci.Snapshot, h []byte) ([]byte, *abci.Snapshot) {
			sn.Metadata = append([]byte(nil), sn.Metadata...)
			sn.Metadata[len(sn.Metadata)-1] ^= 1
			return h, sn
		}, abci.ResponseOfferSnapshot_REJECT},
		{"chunks", func(sn *abci.Snapshot, h []byte) ([]byte, *abci.Snapshot) { sn.Chunks++; return h, sn }, abci.ResponseOfferSnapshot_REJECT},
		{"height", func(sn *abci.Snapshot, h []byte) ([]byte, *abci.Snapshot) { sn.Height = 0; return h, sn }, abci.ResponseOfferSnapshot_REJECT},
	} {
		t.Run(c.name, func(t *testing.T) {
			sn := *good
			h, offered := c.edit(&sn, appHash)
			b := newApp(t, t.TempDir(), fold.Ed25519P256{})
			if r, _ := b.OfferSnapshot(ctx, &abci.RequestOfferSnapshot{Snapshot: offered, AppHash: h}); r.Result != c.want {
				t.Fatalf("got %v, want %v", r.Result, c.want)
			}
		})
	}
}

func TestApplyWithoutOffer(t *testing.T) {
	b := newApp(t, t.TempDir(), fold.Ed25519P256{})
	if r, _ := b.ApplySnapshotChunk(ctx, &abci.RequestApplySnapshotChunk{Chunk: []byte{1}}); r.Result != abci.ResponseApplySnapshotChunk_ABORT {
		t.Fatalf("apply without an offer: %v", r)
	}
	if r, _ := b.LoadSnapshotChunk(ctx, &abci.RequestLoadSnapshotChunk{Height: 9, Format: snapshotFormat}); len(r.Chunk) != 0 {
		t.Fatal("a chunk of a missing snapshot")
	}
}

func TestStateSyncRestartAndRetry(t *testing.T) {
	w := newNet(t, 4)
	w.blocks(5)
	sn := newest(t, w.app)
	b := newApp(t, t.TempDir(), fold.Ed25519P256{})
	appHash := w.log[sn.Height-1].hash
	b.OfferSnapshot(ctx, &abci.RequestOfferSnapshot{Snapshot: sn, AppHash: appHash})
	if r, _ := b.ApplySnapshotChunk(ctx, &abci.RequestApplySnapshotChunk{Index: 1, Chunk: chunk(t, w.app, sn, 1)}); r.Result != abci.ResponseApplySnapshotChunk_RETRY_SNAPSHOT {
		t.Fatalf("a chunk out of order: %v", r)
	}
	b.OfferSnapshot(ctx, &abci.RequestOfferSnapshot{Snapshot: sn, AppHash: appHash})
	for i := range sn.Chunks {
		if r, _ := b.ApplySnapshotChunk(ctx, &abci.RequestApplySnapshotChunk{Index: i, Chunk: chunk(t, w.app, sn, i)}); r.Result != abci.ResponseApplySnapshotChunk_ACCEPT {
			t.Fatalf("chunk %d: %v", i, r)
		}
	}
	c := newApp(t, b.cfg.Dir, fold.Ed25519P256{})
	if r, _ := c.CheckTx(ctx, &abci.RequestCheckTx{Tx: w.log[4].txs[0]}); r.IsOK() {
		t.Fatal("CheckTx before the first block after a state sync")
	}
	w.replayOn(c)
	for _, req := range []*abci.RequestLoadSnapshotChunk{
		{Height: sn.Height, Format: 2, Chunk: 0},
		{Height: sn.Height, Format: sn.Format, Chunk: sn.Chunks},
	} {
		if r, _ := w.app.LoadSnapshotChunk(ctx, req); len(r.Chunk) != 0 {
			t.Fatalf("%v: a chunk", req)
		}
	}
}

func TestChunksFitTheLimit(t *testing.T) {
	w := newNet(t, 4)
	w.blocks(4)
	sv := w.app.store.Get(4)
	limit := 200
	store, err := OpenStore(t.TempDir(), 2, limit)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Save(4, sv.Time, nil, w.app.s, 14); err != nil {
		t.Fatal(err)
	}
	small := store.Get(4)
	if small == nil || small.Meta.ChunkLog >= 14 {
		t.Fatalf("chunk log %d, %d chunks", small.Meta.ChunkLog, len(small.Chunks))
	}
	for _, c := range small.Chunks {
		if len(c) > limit && small.Meta.ChunkLog > 0 {
			t.Fatalf("a chunk of %d bytes", len(c))
		}
	}
}

func TestServeWhileSaving(t *testing.T) {
	w := newNet(t, 4)
	w.blocks(2)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 200 {
			res, _ := w.app.ListSnapshots(ctx, &abci.RequestListSnapshots{})
			for _, sn := range res.Snapshots {
				w.app.LoadSnapshotChunk(ctx, &abci.RequestLoadSnapshotChunk{Height: sn.Height, Format: sn.Format})
			}
		}
	}()
	w.blocks(6)
	<-done
}

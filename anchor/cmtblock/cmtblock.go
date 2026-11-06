package cmtblock

import (
	"errors"
	"time"

	"github.com/cometbft/cometbft/types"

	"github.com/crn4/writ/block"
)

var ErrUnrepresentable = errors.New("cmtblock: the header or commit has no form on the wire")

func Time(t time.Time) (block.Time, error) {
	s := t.Unix()
	if s < block.MinSeconds || s > block.MaxSeconds {
		return block.Time{}, ErrUnrepresentable
	}
	return block.Time{Seconds: s, Nanos: uint32(t.Nanosecond())}, nil
}

func ID(id types.BlockID) block.ID {
	return block.ID{Hash: id.Hash, Parts: block.PartSet{Total: id.PartSetHeader.Total, Hash: id.PartSetHeader.Hash}}
}

func Header(h *types.Header) (block.Header, error) {
	if h == nil || h.Height < 0 {
		return block.Header{}, ErrUnrepresentable
	}
	t, err := Time(h.Time)
	if err != nil {
		return block.Header{}, err
	}
	return block.Header{
		Block: h.Version.Block, App: h.Version.App, ChainID: []byte(h.ChainID), Height: h.Height, Time: t,
		LastBlock: ID(h.LastBlockID), LastCommit: h.LastCommitHash, Data: h.DataHash, Validators: h.ValidatorsHash,
		NextValidators: h.NextValidatorsHash, Consensus: h.ConsensusHash, AppHash: h.AppHash, LastResults: h.LastResultsHash,
		Evidence: h.EvidenceHash, Proposer: h.ProposerAddress,
	}, nil
}

func Commit(c *types.Commit) (block.Commit, error) {
	if c == nil || c.Height < 0 || c.Round < 0 {
		return block.Commit{}, ErrUnrepresentable
	}
	out := block.Commit{Height: c.Height, Round: c.Round, BlockID: ID(c.BlockID), Sigs: make([]block.Sig, len(c.Signatures))}
	for i := range c.Signatures {
		s := &c.Signatures[i]
		switch s.BlockIDFlag {
		case types.BlockIDFlagAbsent:
			if len(s.ValidatorAddress) != 0 || !s.Timestamp.IsZero() || len(s.Signature) != 0 {
				return block.Commit{}, ErrUnrepresentable
			}
			out.Sigs[i] = block.Sig{Flag: block.FlagAbsent}
		case types.BlockIDFlagCommit, types.BlockIDFlagNil:
			t, err := Time(s.Timestamp)
			if err != nil {
				return block.Commit{}, err
			}
			out.Sigs[i] = block.Sig{Flag: block.Flag(s.BlockIDFlag), Address: s.ValidatorAddress, Time: t, Signature: s.Signature}
		default:
			return block.Commit{}, ErrUnrepresentable
		}
	}
	return out, nil
}

func AppendRecord(dst []byte, h *types.Header, c *types.Commit, txs types.Txs) ([]byte, error) {
	bh, err := Header(h)
	if err != nil {
		return nil, err
	}
	bc, err := Commit(c)
	if err != nil {
		return nil, err
	}
	raw := make([][]byte, len(txs))
	for i := range txs {
		raw[i] = txs[i]
	}
	return block.AppendRecord(dst, &bh, &bc, raw), nil
}

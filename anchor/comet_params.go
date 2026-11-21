package anchor

import (
	"errors"
	"reflect"
	"time"

	"github.com/cometbft/cometbft/types"
)

const (
	evidenceMaxAgeBlocks = 1
	evidenceMaxAge       = time.Second
)

var ErrCometParams = errors.New("anchor: the CometBFT consensus parameters are not this release's; a network with other parameters needs another release")

func cometParams(appVersion uint64) *types.ConsensusParams {
	return &types.ConsensusParams{
		Block:     types.BlockParams{MaxBytes: 22020096, MaxGas: -1},
		Evidence:  types.EvidenceParams{MaxAgeNumBlocks: evidenceMaxAgeBlocks, MaxAgeDuration: evidenceMaxAge, MaxBytes: 0},
		Validator: types.ValidatorParams{PubKeyTypes: []string{types.ABCIPubKeyTypeEd25519}},
		Version:   types.VersionParams{App: appVersion},
		ABCI:      types.ABCIParams{VoteExtensionsEnableHeight: 0},
	}
}

func ownCometParams(p *types.ConsensusParams) error {
	if p == nil || !reflect.DeepEqual(*p, *cometParams(p.Version.App)) {
		return ErrCometParams
	}
	return nil
}

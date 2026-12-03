package anchor

import (
	"os"
	"path/filepath"

	cmtcfg "github.com/cometbft/cometbft/config"
	"github.com/cometbft/cometbft/p2p"
	"github.com/cometbft/cometbft/privval"
	"github.com/cometbft/cometbft/types"
)

func (tn *Testnet) Follower(i int) error {
	home := tn.Home(i)
	cfg := cmtcfg.DefaultConfig()
	cfg.SetRoot(home)
	for _, d := range []string{filepath.Dir(cfg.GenesisFile()), filepath.Dir(cfg.PrivValidatorStateFile())} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	src := cmtcfg.DefaultConfig()
	src.SetRoot(tn.Home(0))
	doc, err := types.GenesisDocFromFile(src.GenesisFile())
	if err != nil {
		return err
	}
	if err := doc.SaveAs(cfg.GenesisFile()); err != nil {
		return err
	}
	privval.GenFilePV(cfg.PrivValidatorKeyFile(), cfg.PrivValidatorStateFile()).Save()
	if _, err := p2p.LoadOrGenNodeKey(cfg.NodeKeyFile()); err != nil {
		return err
	}
	nc := DefaultNodeConfig(home)
	tn.tune(&nc, i)
	return SaveNodeConfig(home, &nc)
}

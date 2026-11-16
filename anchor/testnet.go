package anchor

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	cmtcfg "github.com/cometbft/cometbft/config"
	"github.com/cometbft/cometbft/crypto/ed25519"
	"github.com/cometbft/cometbft/p2p"
	"github.com/cometbft/cometbft/privval"
	"github.com/cometbft/cometbft/types"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/internal/osfile"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

const FreshnessFile = "freshness.key"

type Testnet struct {
	Dir         string
	Anchors     int
	Followers   int
	Host        string
	BasePort    int
	Renewal     int64
	CommitMS    int64
	Snapshots   int64
	Keep        int
	SourceConns int
	ids         []p2p.ID
}

func (tn *Testnet) Home(i int) string {
	return filepath.Join(tn.Dir, fmt.Sprintf("anchor-%d", i))
}

func (tn *Testnet) port(i, k int) int {
	return tn.BasePort + 3*i + k
}

func (tn *Testnet) RPC(i int) string {
	return fmt.Sprintf("tcp://%s:%d", tn.Host, tn.port(i, 1))
}

func (tn *Testnet) Service(i int) string {
	return fmt.Sprintf("tcp://%s:%d", tn.Host, tn.port(i, 2))
}

func (tn *Testnet) URL(i int) string {
	return fmt.Sprintf("https://%s:%d", tn.Host, tn.port(i, 2))
}

func (tn *Testnet) Reflect(i int) string {
	return fmt.Sprintf("udp://%s:%d", tn.Host, tn.port(i, 2))
}

func (tn *Testnet) Keys() ([]genesis.Anchor, error) {
	if tn.Anchors < 1 || !filepath.IsAbs(tn.Dir) {
		return nil, ErrConfig
	}
	tn.ids = make([]p2p.ID, tn.Anchors)
	var anchors []genesis.Anchor
	for i := range tn.Anchors {
		home := tn.Home(i)
		cfg := cmtcfg.DefaultConfig()
		cfg.SetRoot(home)
		for _, d := range []string{filepath.Dir(cfg.GenesisFile()), filepath.Dir(cfg.PrivValidatorStateFile())} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				return nil, err
			}
		}
		var pv *privval.FilePV
		switch _, err := os.Stat(cfg.PrivValidatorKeyFile()); {
		case errors.Is(err, fs.ErrNotExist):
			pv = privval.GenFilePV(cfg.PrivValidatorKeyFile(), cfg.PrivValidatorStateFile())
			pv.Save()
		case err != nil:
			return nil, err
		default:
			if _, err := os.Stat(cfg.PrivValidatorStateFile()); errors.Is(err, fs.ErrNotExist) {
				pv = privval.LoadFilePVEmptyState(cfg.PrivValidatorKeyFile(), cfg.PrivValidatorStateFile())
				pv.Save()
			} else {
				pv = privval.LoadFilePV(cfg.PrivValidatorKeyFile(), cfg.PrivValidatorStateFile())
			}
		}
		nk, err := p2p.LoadOrGenNodeKey(cfg.NodeKeyFile())
		if err != nil {
			return nil, err
		}
		tn.ids[i] = nk.ID()
		path := filepath.Join(home, FreshnessFile)
		fresh, err := LoadFreshness(path)
		if errors.Is(err, fs.ErrNotExist) {
			if fresh, err = sig.GenerateKey(sig.Ed25519, rand.Reader); err == nil {
				err = saveFreshness(path, &fresh)
			}
		}
		if err != nil {
			return nil, err
		}
		pub := fresh.Public()
		fp, err := op.NewPubKey(pub.Alg(), pub.AppendBytes(nil))
		if err != nil {
			return nil, err
		}
		anchors = append(anchors, genesis.Anchor{Validator: hex.EncodeToString(pv.Key.PubKey.Bytes()), Freshness: genesis.KeyOf(fp)})
	}
	for i := tn.Anchors; i < tn.Anchors+tn.Followers; i++ {
		cfg := cmtcfg.DefaultConfig()
		cfg.SetRoot(tn.Home(i))
		if err := os.MkdirAll(filepath.Dir(cfg.NodeKeyFile()), 0o700); err != nil {
			return nil, err
		}
		nk, err := p2p.LoadOrGenNodeKey(cfg.NodeKeyFile())
		if err != nil {
			return nil, err
		}
		tn.ids = append(tn.ids, nk.ID())
	}
	return anchors, nil
}

func (tn *Testnet) NodeIDs() []p2p.ID { return tn.ids }

func (tn *Testnet) Generate(g *genesis.Genesis) error {
	if g.Time == 0 {
		return ErrConfig
	}
	anchors, err := tn.Keys()
	if err != nil {
		return err
	}
	g.Anchors = anchors
	doc, err := CometGenesis(g)
	if err != nil {
		return err
	}
	return tn.Write(doc)
}

func CometGenesis(g *genesis.Genesis) (*types.GenesisDoc, error) {
	if g.Time == 0 || len(g.Anchors) == 0 {
		return nil, ErrConfig
	}
	if _, err := g.State(); err != nil {
		return nil, err
	}
	validators := make([]types.GenesisValidator, 0, len(g.Anchors))
	for i, a := range g.Anchors {
		raw, err := hex.DecodeString(a.Validator)
		if err != nil || len(raw) != ed25519.PubKeySize {
			return nil, ErrConfig
		}
		pk := ed25519.PubKey(raw)
		validators = append(validators, types.GenesisValidator{Address: pk.Address(), PubKey: pk, Power: 1, Name: fmt.Sprintf("anchor-%d", i)})
	}
	appState, err := genesis.Marshal(g)
	if err != nil {
		return nil, err
	}
	doc := &types.GenesisDoc{GenesisTime: time.Unix(int64(g.Time), 0).UTC(), ChainID: g.ChainID, InitialHeight: 1,
		ConsensusParams: types.DefaultConsensusParams(), Validators: validators, AppState: appState}
	if err := doc.ValidateAndComplete(); err != nil {
		return nil, err
	}
	return doc, nil
}

func (tn *Testnet) Write(doc *types.GenesisDoc) error {
	if len(tn.ids) != tn.Anchors+tn.Followers {
		return ErrConfig
	}
	for i := range tn.Anchors {
		home := tn.Home(i)
		cfg := cmtcfg.DefaultConfig()
		cfg.SetRoot(home)
		if err := doc.SaveAs(cfg.GenesisFile()); err != nil {
			return err
		}
		nc := DefaultNodeConfig(home)
		tn.tune(&nc, i)
		if err := SaveNodeConfig(home, &nc); err != nil {
			return err
		}
	}
	return nil
}

func (tn *Testnet) tune(nc *NodeConfig, i int) {
	nc.P2P = fmt.Sprintf("tcp://%s:%d", tn.Host, tn.port(i, 0))
	nc.RPC = tn.RPC(i)
	nc.Service = tn.Service(i)
	nc.Reflect = tn.Reflect(i)
	nc.LocalPeers = true
	nc.PulsePeers = nil
	for j := range tn.Anchors {
		if j != i {
			nc.PulsePeers = append(nc.PulsePeers, tn.URL(j))
		}
	}
	if tn.Renewal > 0 {
		nc.App.RenewalSeconds = uint64(tn.Renewal)
	}
	if tn.SourceConns > 0 {
		nc.ServiceSourceConns = tn.SourceConns
	}
	if tn.CommitMS > 0 {
		nc.CommitTimeoutMS = tn.CommitMS
	}
	if tn.Snapshots > 0 {
		nc.App.SnapshotOps, nc.App.SnapshotSeconds, nc.App.SnapshotMinSeconds = int(tn.Snapshots), 1, 0
	}
	if tn.Keep > 0 {
		nc.App.SnapshotKeep = tn.Keep
	}
	for j := range len(tn.ids) {
		if j != i {
			nc.Peers = append(nc.Peers, fmt.Sprintf("%s@%s:%d", tn.ids[j], tn.Host, tn.port(j, 0)))
		}
	}
}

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

func saveFreshness(path string, k *sig.PrivateKey) error {
	f, err := osfile.CreatePrivate(path)
	if err != nil {
		return err
	}
	secret := k.AppendSecret(nil)
	b := codec.AppendBytes(codec.AppendUint(codec.AppendArray(nil, 2), uint64(k.Alg())), secret)
	clear(secret)
	_, err = f.Write(b)
	clear(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

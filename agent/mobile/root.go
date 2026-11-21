package mobile

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/crn4/writ/agent/follow"
	"github.com/crn4/writ/agent/keys"
	"github.com/crn4/writ/bundle"
	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/internal/osfile"
	"github.com/crn4/writ/ledger"
)

const (
	rootFile     = "root"
	freshFile    = "fresh"
	ledgerDir    = "ledger"
	strandedFile = "ledger.stranded"
	rootVersion  = 2
	identityTag  = "writ/phone-ledger\x00"
)

var errRoot = errors.New("mobile: malformed root file")

type root struct {
	identity [32]byte
	trust    follow.Trust
}

func identity(n *bundle.Network, k *keys.Keys) ([32]byte, error) {
	g, err := genesis.Marshal(&n.Genesis)
	if err != nil {
		return [32]byte{}, err
	}
	h := sha256.New()
	h.Write([]byte(identityTag))
	h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(g))))
	h.Write(g)
	id := k.NodePublic().ID()
	h.Write(id[:])
	wg := k.WireGuardPublic()
	h.Write(wg[:])
	var out [32]byte
	h.Sum(out[:0])
	return out, nil
}

func (r *root) append(dst []byte) []byte {
	dst = codec.AppendArray(dst, 4)
	dst = codec.AppendUint(dst, rootVersion)
	dst = codec.AppendBytes(dst, r.identity[:])
	dst = codec.AppendUint(dst, uint64(r.trust.Height))
	return codec.AppendBytes(dst, r.trust.Hash[:])
}

func decodeRoot(b []byte) (root, error) {
	var r root
	d := codec.NewDecoder(b)
	if d.ArrayOf(4) != nil {
		return r, errRoot
	}
	v, err := d.Uint()
	if err != nil || v != rootVersion || d.FixedBytes(r.identity[:]) != nil {
		return r, errRoot
	}
	h, err := d.Uint()
	if err != nil || h > 1<<62 || d.FixedBytes(r.trust.Hash[:]) != nil || d.Done() != nil || h == 0 && r.trust.Hash != [32]byte{} {
		return r, errRoot
	}
	r.trust.Height = int64(h)
	return r, nil
}

func saveRoot(dir string, r *root) error {
	return osfile.WriteAtomic(filepath.Join(dir, rootFile), r.append(nil), 0o600)
}

func wipe(dir string) error {
	names := []string{rootFile, rootFile + ".tmp", freshFile, freshFile + ".tmp", ledgerDir, ledgerDir + ".new", ledgerDir + ".tried", ledgerDir + ".old", strandedFile}
	for _, name := range []string{rootFile, freshFile, strandedFile} {
		left, err := filepath.Glob(filepath.Join(dir, "."+name+".*"))
		if err != nil {
			return err
		}
		for _, l := range left {
			names = append(names, filepath.Base(l))
		}
	}
	for _, name := range names {
		if err := os.RemoveAll(filepath.Join(dir, name)); err != nil {
			return err
		}
	}
	return nil
}

func prepare(dir string, n *bundle.Network, k *keys.Keys) (root, bool, error) {
	id, err := identity(n, k)
	if err != nil {
		return root{}, false, err
	}
	b, err := os.ReadFile(filepath.Join(dir, rootFile))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return root{}, false, err
	}
	if r, err := decodeRoot(b); err == nil && r.identity == id {
		return r, false, nil
	}
	if err := wipe(dir); err != nil {
		return root{}, false, err
	}
	r := root{identity: id}
	return r, true, saveRoot(dir, &r)
}

func Reset(dir string) error { return wipe(dir) }

func unverified(r *root, ledger uint64) bool { return r.trust.Height == 0 && ledger > 0 }

func trustFor(n *bundle.Network, saved follow.Trust, ledger uint64) follow.Trust {
	if saved.Height == 0 || n.TrustHeight > ledger && n.TrustHeight > uint64(saved.Height) {
		return follow.Trust{Height: int64(n.TrustHeight), Hash: n.TrustHash}
	}
	return saved
}

func openLedger(dir string, g *genesis.Genesis) (*ledger.Ledger, error) {
	if _, err := os.Stat(filepath.Join(dir, ledger.GenesisFile)); errors.Is(err, fs.ErrNotExist) {
		if err := os.RemoveAll(dir); err != nil {
			return nil, err
		}
		if err := ledger.Init(dir, g); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	l, err := ledger.Open(dir, fold.Ed25519P256{})
	if err != nil {
		return nil, err
	}
	lg := l.Genesis()
	have, err1 := genesis.Marshal(&lg)
	want, err2 := genesis.Marshal(g)
	if err1 != nil || err2 != nil || !bytes.Equal(have, want) {
		return nil, errGenesis
	}
	return l, nil
}

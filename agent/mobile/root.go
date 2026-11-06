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
	"github.com/crn4/writ/ledger"
)

const (
	rootFile    = "root"
	freshFile   = "fresh"
	ledgerDir   = "ledger"
	rootVersion = 1
	identityTag = "writ/phone-ledger\x00"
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
	h.Write(binary.BigEndian.AppendUint64(nil, n.TrustHeight))
	h.Write(n.TrustHash[:])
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
	if err != nil || h == 0 || h > 1<<62 || d.FixedBytes(r.trust.Hash[:]) != nil || d.Done() != nil {
		return r, errRoot
	}
	r.trust.Height = int64(h)
	return r, nil
}

func saveRoot(dir string, r *root) error {
	path := filepath.Join(dir, rootFile)
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(r.append(nil)); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func wipe(dir string) error {
	for _, name := range []string{rootFile, rootFile + ".tmp", freshFile, freshFile + ".tmp", ledgerDir} {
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
	if err == nil {
		if r, err := decodeRoot(b); err == nil && r.identity == id {
			return r, false, nil
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return root{}, false, err
	}
	if err := wipe(dir); err != nil {
		return root{}, false, err
	}
	r := root{identity: id, trust: follow.Trust{Height: int64(n.TrustHeight), Hash: n.TrustHash}}
	return r, true, saveRoot(dir, &r)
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

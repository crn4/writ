package keyfile

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

const (
	version     = 1
	saltSize    = 16
	keySize     = chacha20poly1305.KeySize
	maxFileSize = 1 << 10
)

var (
	ErrFormat      = errors.New("keyfile: malformed key file")
	ErrPassphrase  = errors.New("keyfile: wrong passphrase or damaged file")
	ErrPermissions = errors.New("keyfile: key file is readable by others")
	ErrKDF         = errors.New("keyfile: key derivation parameters out of range")
)

type KDF struct {
	Time      uint32 `json:"time"`
	MemoryKiB uint32 `json:"memory_kib"`
	Threads   uint8  `json:"threads"`
}

func DefaultKDF() KDF {
	return KDF{Time: 3, MemoryKiB: 64 << 10, Threads: 4}
}

func (k KDF) Validate() error {
	if k.Time < 1 || k.Time > 16 || k.MemoryKiB < 8<<10 || k.MemoryKiB > 4<<20 || k.Threads < 1 || k.Threads > 16 {
		return ErrKDF
	}
	return nil
}

func (k KDF) derive(passphrase, salt []byte) []byte {
	return argon2.IDKey(passphrase, salt, k.Time, k.MemoryKiB, k.Threads, keySize)
}

func Seal(k *sig.PrivateKey, passphrase []byte, kdf KDF, rand io.Reader) ([]byte, error) {
	if k.Alg() != sig.Ed25519 && k.Alg() != sig.P256 {
		return nil, sig.ErrAlg
	}
	pub := k.Public()
	secret := k.AppendSecret(nil)
	defer clear(secret)
	return seal(k.Alg(), pub.AppendBytes(nil), secret, passphrase, kdf, rand)
}

func seal(alg sig.Alg, pub, secret, passphrase []byte, kdf KDF, rand io.Reader) ([]byte, error) {
	if err := kdf.Validate(); err != nil {
		return nil, err
	}
	var salt [saltSize]byte
	var nonce [chacha20poly1305.NonceSizeX]byte
	if _, err := io.ReadFull(rand, salt[:]); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(rand, nonce[:]); err != nil {
		return nil, err
	}
	b := codec.AppendArray(nil, 7)
	b = codec.AppendUint(b, version)
	b = codec.AppendUint(b, uint64(alg))
	b = codec.AppendBytes(b, pub)
	b = codec.AppendArray(b, 3)
	b = codec.AppendUint(b, uint64(kdf.Time))
	b = codec.AppendUint(b, uint64(kdf.MemoryKiB))
	b = codec.AppendUint(b, uint64(kdf.Threads))
	b = codec.AppendBytes(b, salt[:])
	aad := len(b)
	b = codec.AppendBytes(b, nonce[:])
	key := kdf.derive(passphrase, salt[:])
	defer clear(key)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	return codec.AppendBytes(b, aead.Seal(nil, nonce[:], secret, b[:aad])), nil
}

type header struct {
	alg   sig.Alg
	pub   op.PubKey
	kdf   KDF
	salt  []byte
	aad   []byte
	nonce []byte
	box   []byte
}

func parse(b []byte) (header, error) {
	var h header
	d := codec.NewDecoder(b)
	if d.ArrayOf(7) != nil {
		return h, ErrFormat
	}
	v, err := d.Uint()
	if err != nil || v != version {
		return h, ErrFormat
	}
	alg, err := d.Uint()
	if err != nil || alg > 0xff {
		return h, ErrFormat
	}
	h.alg = sig.Alg(alg)
	raw, err := d.Bytes()
	if err != nil {
		return h, ErrFormat
	}
	if _, err := sig.ParsePublicKey(h.alg, raw); err != nil {
		return h, ErrFormat
	}
	if h.pub, err = op.NewPubKey(h.alg, bytes.Clone(raw)); err != nil {
		return h, ErrFormat
	}
	if d.ArrayOf(3) != nil {
		return h, ErrFormat
	}
	var params [3]uint32
	for i := range params {
		if params[i], err = d.Uint32(); err != nil {
			return h, ErrFormat
		}
	}
	if params[2] > 0xff {
		return h, ErrKDF
	}
	h.kdf = KDF{Time: params[0], MemoryKiB: params[1], Threads: uint8(params[2])}
	if err := h.kdf.Validate(); err != nil {
		return h, err
	}
	if h.salt, err = d.Bytes(); err != nil || len(h.salt) != saltSize {
		return h, ErrFormat
	}
	h.aad = b[:d.Offset()]
	if h.nonce, err = d.Bytes(); err != nil || len(h.nonce) != chacha20poly1305.NonceSizeX {
		return h, ErrFormat
	}
	if h.box, err = d.Bytes(); err != nil || len(h.box) != sig.SecretSize+chacha20poly1305.Overhead {
		return h, ErrFormat
	}
	if d.Done() != nil {
		return h, ErrFormat
	}
	return h, nil
}

func Public(b []byte) (op.PubKey, error) {
	h, err := parse(b)
	return h.pub, err
}

func Open(b []byte, passphrase []byte) (sig.PrivateKey, error) {
	h, err := parse(b)
	if err != nil {
		return sig.PrivateKey{}, err
	}
	key := h.kdf.derive(passphrase, h.salt)
	defer clear(key)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return sig.PrivateKey{}, err
	}
	secret, err := aead.Open(nil, h.nonce, h.box, h.aad)
	if err != nil {
		return sig.PrivateKey{}, ErrPassphrase
	}
	defer clear(secret)
	k, err := sig.NewPrivateKey(h.alg, secret)
	if err != nil {
		return sig.PrivateKey{}, ErrFormat
	}
	pub := k.Public()
	if got, err := op.NewPubKey(h.alg, pub.AppendBytes(nil)); err != nil || got.ID() != h.pub.ID() {
		return sig.PrivateKey{}, ErrFormat
	}
	return k, nil
}

func Write(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}

func Read(path string) ([]byte, error) {
	if info, err := os.Lstat(path); err != nil {
		return nil, err
	} else if !info.Mode().IsRegular() {
		return nil, ErrFormat
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, ErrFormat
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, ErrPermissions
	}
	if info.Size() > maxFileSize {
		return nil, ErrFormat
	}
	return io.ReadAll(io.LimitReader(f, maxFileSize))
}

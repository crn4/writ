package keyfile

import (
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/sig"
)

var cheap = KDF{Time: 1, MemoryKiB: 8 << 10, Threads: 1}

func sealed(t *testing.T, alg sig.Alg, pass string) (sig.PrivateKey, []byte) {
	t.Helper()
	k, err := sig.GenerateKey(alg, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Seal(&k, []byte(pass), cheap, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k, b
}

func TestRoundTrip(t *testing.T) {
	for _, alg := range []sig.Alg{sig.Ed25519, sig.P256} {
		k, b := sealed(t, alg, "correct horse")
		got, err := Open(b, []byte("correct horse"))
		if err != nil {
			t.Fatal(err)
		}
		want, have := k.Public(), got.Public()
		if string(want.AppendBytes(nil)) != string(have.AppendBytes(nil)) {
			t.Fatal("another key came back")
		}
		pub, err := Public(b)
		if err != nil || string(pub.Bytes) != string(want.AppendBytes(nil)) || pub.Alg != alg {
			t.Fatalf("public key from the header: %v", err)
		}
		if _, err := Open(b, []byte("correct horsf")); err != ErrPassphrase {
			t.Fatalf("wrong passphrase: got %v", err)
		}
	}
}

func TestEveryByteIsAuthenticated(t *testing.T) {
	_, b := sealed(t, sig.Ed25519, "p")
	for i := range b {
		c := append([]byte(nil), b...)
		c[i] ^= 0x01
		if _, err := Open(c, []byte("p")); err == nil {
			t.Fatalf("byte %d flipped: accepted", i)
		}
	}
	for n := range len(b) {
		if _, err := Open(b[:n], []byte("p")); err == nil {
			t.Fatalf("truncated to %d: accepted", n)
		}
	}
}

func TestHeaderIsBound(t *testing.T) {
	other, _ := sealed(t, sig.Ed25519, "p")
	_, b := sealed(t, sig.Ed25519, "p")
	pub := other.Public()
	h, err := parse(b)
	if err != nil {
		t.Fatal(err)
	}
	f := codec.AppendArray(nil, 7)
	f = codec.AppendUint(f, version)
	f = codec.AppendUint(f, uint64(sig.Ed25519))
	f = codec.AppendBytes(f, pub.AppendBytes(nil))
	f = codec.AppendArray(f, 3)
	f = codec.AppendUint(f, uint64(h.kdf.Time))
	f = codec.AppendUint(f, uint64(h.kdf.MemoryKiB))
	f = codec.AppendUint(f, uint64(h.kdf.Threads))
	f = codec.AppendBytes(f, h.salt)
	f = codec.AppendBytes(f, h.nonce)
	f = codec.AppendBytes(f, h.box)
	if _, err := Open(f, []byte("p")); err != ErrPassphrase {
		t.Fatalf("another public key in the header: got %v", err)
	}
}

func TestSecretMatchesHeader(t *testing.T) {
	k, _ := sealed(t, sig.Ed25519, "p")
	other, _ := sealed(t, sig.Ed25519, "p")
	pub := other.Public()
	b, err := seal(sig.Ed25519, pub.AppendBytes(nil), k.AppendSecret(nil), []byte("p"), cheap, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(b, []byte("p")); err != ErrFormat {
		t.Fatalf("secret of another key: got %v", err)
	}
}

func fakeFile(alg sig.Alg, v uint64, pub []byte) []byte {
	return fakeSized(alg, v, pub, saltSize, 24, 48)
}

func fakeSized(alg sig.Alg, v uint64, pub []byte, salt, nonce, box int) []byte {
	f := codec.AppendArray(nil, 7)
	f = codec.AppendUint(f, v)
	f = codec.AppendUint(f, uint64(alg))
	f = codec.AppendBytes(f, pub)
	f = codec.AppendArray(f, 3)
	f = codec.AppendUint(f, uint64(cheap.Time))
	f = codec.AppendUint(f, uint64(cheap.MemoryKiB))
	f = codec.AppendUint(f, uint64(cheap.Threads))
	f = codec.AppendBytes(f, make([]byte, salt))
	f = codec.AppendBytes(f, make([]byte, nonce))
	return codec.AppendBytes(f, make([]byte, box))
}

func TestHeaderRejects(t *testing.T) {
	k, _ := sealed(t, sig.Ed25519, "p")
	pub := k.Public()
	notPoint := append([]byte{1}, make([]byte, 31)...)
	for name, b := range map[string][]byte{
		"not a point": fakeFile(sig.Ed25519, version, notPoint),
		"version 2":   fakeFile(sig.Ed25519, 2, pub.AppendBytes(nil)),
		"unknown alg": fakeFile(sig.Alg(9), version, pub.AppendBytes(nil)),
		"salt 17":     fakeSized(sig.Ed25519, version, pub.AppendBytes(nil), 17, 24, 48),
		"nonce 23":    fakeSized(sig.Ed25519, version, pub.AppendBytes(nil), saltSize, 23, 48),
		"box 49":      fakeSized(sig.Ed25519, version, pub.AppendBytes(nil), saltSize, 24, 49),
	} {
		if _, err := Public(b); err != ErrFormat {
			t.Fatalf("%s: Public got %v", name, err)
		}
		if _, err := Open(b, []byte("p")); err != ErrFormat {
			t.Fatalf("%s: Open got %v", name, err)
		}
	}
	if _, err := Seal(&sig.PrivateKey{}, []byte("p"), cheap, rand.Reader); err != sig.ErrAlg {
		t.Fatalf("zero key: got %v", err)
	}
}

func TestKDFBounds(t *testing.T) {
	k, _ := sealed(t, sig.Ed25519, "p")
	for _, kdf := range []KDF{
		{0, 8 << 10, 1}, {17, 8 << 10, 1}, {1, 8<<10 - 1, 1}, {1, 4<<20 + 1, 1}, {1, 8 << 10, 0}, {1, 8 << 10, 17},
	} {
		if _, err := Seal(&k, []byte("p"), kdf, rand.Reader); err != ErrKDF {
			t.Fatalf("%+v: got %v", kdf, err)
		}
	}
	if err := DefaultKDF().Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestFiles(t *testing.T) {
	_, b := sealed(t, sig.Ed25519, "p")
	path := filepath.Join(t.TempDir(), "admin.key")
	if err := Write(path, b); err != nil {
		t.Fatal(err)
	}
	if err := Write(path, b); !errors.Is(err, os.ErrExist) {
		t.Fatalf("overwrite: got %v", err)
	}
	got, err := Read(path)
	if err != nil || string(got) != string(b) {
		t.Fatalf("read back: %v", err)
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(path); err != ErrPermissions {
		t.Fatalf("group-readable: got %v", err)
	}
	if _, err := Read(filepath.Dir(path)); err != ErrFormat {
		t.Fatalf("directory: got %v", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	link := path + ".link"
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(link); err != ErrFormat {
		t.Fatalf("symlink: got %v", err)
	}
	big := filepath.Join(filepath.Dir(path), "big.key")
	if err := os.WriteFile(big, make([]byte, 4<<10), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(big); err != ErrFormat {
		t.Fatalf("4 KiB file: got %v", err)
	}
}

func FuzzParse(f *testing.F) {
	k, err := sig.GenerateKey(sig.P256, rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	b, err := Seal(&k, nil, cheap, rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(b)
	f.Fuzz(func(t *testing.T, b []byte) {
		h, err := parse(b)
		if err != nil {
			return
		}
		if h.kdf.Validate() != nil || len(h.salt) != saltSize || len(h.nonce) != 24 || len(h.box) != 48 {
			t.Fatal("parsed a file with out-of-range fields")
		}
		if _, err := sig.ParsePublicKey(h.alg, h.pub.Bytes); err != nil {
			t.Fatal("parsed a file with an invalid public key")
		}
	})
}

func BenchmarkOpenDefault(b *testing.B) {
	k, err := sig.GenerateKey(sig.Ed25519, rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	f, err := Seal(&k, []byte("p"), DefaultKDF(), rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		if _, err := Open(f, []byte("p")); err != nil {
			b.Fatal(err)
		}
	}
}

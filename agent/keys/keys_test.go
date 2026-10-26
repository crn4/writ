package keys

import (
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/crn4/writ/keyfile"
)

func TestRoundTrip(t *testing.T) {
	k, err := Generate(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "agent.key")
	if err := Save(path, k); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.NodePublic().ID() != k.NodePublic().ID() || got.WireGuard != k.WireGuard || got.WireGuardPublic() != k.WireGuardPublic() {
		t.Fatal("keys changed on disk")
	}
	if k.WireGuardPublic() == [32]byte{} {
		t.Fatal("no WireGuard public key")
	}
}

func TestLoadRefusesSharedFile(t *testing.T) {
	k, err := Generate(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "agent.key")
	if err := Save(path, k); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); !errors.Is(err, keyfile.ErrPermissions) {
		t.Fatalf("got %v", err)
	}
}

func FuzzParse(f *testing.F) {
	k, err := Generate(rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(k.Append(nil))
	f.Fuzz(func(t *testing.T, b []byte) {
		k, err := Parse(b)
		if err != nil {
			return
		}
		again, err := Parse(k.Append(nil))
		if err != nil || again.NodePublic().ID() != k.NodePublic().ID() || again.WireGuard != k.WireGuard {
			t.Fatal("a parsed key file does not round-trip")
		}
	})
}

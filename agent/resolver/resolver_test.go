package resolver

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func TestFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "resolver")
	f, err := NewFiles(dir, []byte("home"), 53)
	if err != nil {
		t.Fatal(err)
	}
	v6, v4 := netip.MustParseAddr("fd01:203:405::7"), netip.MustParseAddr("100.64.0.7")
	if err := f.Integrate([]netip.Addr{v6}); err != nil {
		t.Fatal(err)
	}
	if err := f.Integrate([]netip.Addr{v6, v4}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "home.internal"))
	if err != nil || string(b) != "nameserver fd01:203:405::7\nnameserver 100.64.0.7\n" {
		t.Fatalf("%q %v", b, err)
	}
	if info, err := os.Stat(filepath.Join(dir, "home.internal")); err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("mode %v", info.Mode())
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatalf("left %v", entries)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(f.Path()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the file survived close")
	}
	if err := f.Close(); err != nil {
		t.Fatalf("a second close: %v", err)
	}
	other, _ := NewFiles(dir, []byte("home"), 5353)
	other.Integrate([]netip.Addr{v4})
	if b, _ := os.ReadFile(other.Path()); string(b) != "nameserver 100.64.0.7\nport 5353\n" {
		t.Fatalf("another port: %q", b)
	}
	lo, _ := NewFiles(dir, []byte("home"), 54)
	lo.Integrate([]netip.Addr{netip.MustParseAddr("127.0.0.1")})
	if b, _ := os.ReadFile(lo.Path()); string(b) != "nameserver 127.0.0.1\nport 54\n" {
		t.Fatalf("loopback: %q", b)
	}
}

func TestFilesRefuse(t *testing.T) {
	for _, l := range []string{"", "Home", "a.b", "../x", "a/b"} {
		if _, err := NewFiles(t.TempDir(), []byte(l), 53); err == nil {
			t.Errorf("%q accepted", l)
		}
	}
	dir := t.TempDir()
	os.Chmod(dir, 0o777)
	f, _ := NewFiles(dir, []byte("home"), 53)
	if err := f.Integrate([]netip.Addr{netip.MustParseAddr("100.64.0.7")}); !errors.Is(err, ErrDir) {
		t.Fatalf("a directory writable by others: %v", err)
	}
	link := filepath.Join(t.TempDir(), "link")
	os.Symlink(t.TempDir(), link)
	f, _ = NewFiles(link, []byte("home"), 53)
	if err := f.Integrate([]netip.Addr{netip.MustParseAddr("100.64.0.7")}); !errors.Is(err, ErrDir) {
		t.Fatalf("a directory behind a link: %v", err)
	}
	safe := t.TempDir()
	target := filepath.Join(t.TempDir(), "target")
	os.Symlink(target, filepath.Join(safe, "home.internal.tmp"))
	f, _ = NewFiles(safe, []byte("home"), 53)
	if err := f.Integrate([]netip.Addr{netip.MustParseAddr("100.64.0.7")}); err == nil {
		t.Fatal("wrote through a link")
	}
	if _, err := os.Stat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the link target was created")
	}
	if err := f.Integrate(nil); err == nil {
		t.Fatal("integrated without an address")
	}
}

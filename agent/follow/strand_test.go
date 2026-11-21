package follow

import (
	"os"
	"path/filepath"
	"testing"
)

func TestStrand(t *testing.T) {
	dir := t.TempDir()
	marker, ledger := filepath.Join(dir, "ledger.stranded"), filepath.Join(dir, "ledger")
	for _, d := range []string{filepath.Join(ledger, "sub"), filepath.Join(ledger+".old", "left")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	a, b := Trust{Height: 9, Hash: [32]byte{1}}, Trust{Height: 9, Hash: [32]byte{2}}
	if StrandTried(marker, a) {
		t.Fatal("tried before any attempt")
	}
	if err := Strand(marker, a, ledger); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{ledger, ledger + ".old"} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatalf("%s is left: %v", p, err)
		}
	}
	for _, c := range []struct {
		root Trust
		want bool
	}{{a, true}, {b, false}, {Trust{Height: 10, Hash: [32]byte{1}}, false}} {
		if StrandTried(marker, c.root) != c.want {
			t.Errorf("%+v: tried %v", c.root, !c.want)
		}
	}
	if err := Strand(marker, b, ledger); err != nil || StrandTried(marker, a) || !StrandTried(marker, b) {
		t.Fatalf("a newer trusted block: %v", err)
	}
	if err := Unstrand(marker); err != nil || StrandTried(marker, b) {
		t.Fatalf("after the attempt returned: %v", err)
	}
	if err := Unstrand(marker); err != nil {
		t.Fatalf("no record: %v", err)
	}
}

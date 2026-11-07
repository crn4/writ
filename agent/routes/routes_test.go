//go:build unix

package routes

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/params"
	"golang.org/x/sys/unix"
)

var network = params.ULA{0xfd, 1, 2, 3, 4, 5}

const gwA = "0101010101010101010101010101010101010101010101010101010101010101"
const gwB = "0202020202020202020202020202020202020202020202020202020202020202"

func doc(entries ...string) string {
	return `{"routes": [` + strings.Join(entries, ",") + `]}`
}

func route(gw, prefix string) string { return `{"gateway": "` + gw + `", "prefix": "` + prefix + `"}` }

func TestParse(t *testing.T) {
	for _, c := range []struct {
		name string
		text string
		n    int
	}{
		{"empty", doc(), 0},
		{"one", doc(route(gwA, "10.1.0.0/16")), 1},
		{"two gateways", doc(route(gwA, "10.1.0.0/16"), route(gwB, "2001:db8::/32")), 2},
		{"bad gateway", doc(route(gwA[:62], "10.1.0.0/16")), -1},
		{"gateway not hex", doc(route(strings.Repeat("zz", 32), "10.1.0.0/16")), -1},
		{"host bits", doc(route(gwA, "10.1.0.1/16")), -1},
		{"no length", doc(route(gwA, "10.1.0.0")), -1},
		{"zone", doc(route(gwA, "fe80::%eth0/64")), -1},
		{"mapped", doc(route(gwA, "::ffff:10.1.0.0/112")), -1},
		{"default", doc(route(gwA, "0.0.0.0/0")), -1},
		{"network", doc(route(gwA, "fd01:203:405::/48")), -1},
		{"overlap", doc(route(gwA, "10.0.0.0/8"), route(gwB, "10.1.0.0/16")), -1},
		{"unknown field", `{"routes": [], "exit": true}`, -1},
		{"unknown entry field", `{"routes": [{"gateway": "` + gwA + `", "prefix": "10.1.0.0/16", "metric": 1}]}`, -1},
		{"trailing data", doc() + "{}", -1},
		{"not json", "routes", -1},
		{"over the limit", doc(route(gwA, "10.1.0.0/16"), route(gwA, "10.2.0.0/16"), route(gwA, "10.3.0.0/16")), -1},
	} {
		got, err := Parse([]byte(c.text), network, 2)
		if c.n < 0 {
			if err == nil {
				t.Errorf("%s: accepted", c.name)
			}
			continue
		}
		if err != nil || len(got) != c.n {
			t.Errorf("%s: %v %v", c.name, got, err)
		}
	}
}

func TestEncodeRoundTrip(t *testing.T) {
	text := doc(route(gwB, "2001:db8::/32"), route(gwA, "10.2.0.0/16"), route(gwA, "10.1.0.0/16"))
	c, err := Parse([]byte(text), network, 8)
	if err != nil {
		t.Fatal(err)
	}
	back, err := Parse(Encode(c), network, 8)
	if err != nil || len(back) != 3 || back[0] != c[0] || back[2] != c[2] {
		t.Fatalf("%v %v", back, err)
	}
	if string(Encode(back)) != string(Encode(c)) || !strings.Contains(string(Encode(c)), `"prefix": "2001:db8::/32"`) {
		t.Fatalf("encoding is not canonical:\n%s", Encode(c))
	}
}

func setup(t *testing.T) (string, uint32) {
	dir := filepath.Join(t.TempDir(), "etc")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, "routes.json"), uint32(os.Geteuid())
}

func TestReadWrite(t *testing.T) {
	path, owner := setup(t)
	if c, err := Read(path, owner, network, 8); err != nil || c != nil {
		t.Fatalf("a missing file: %v %v", c, err)
	}
	want, err := Parse([]byte(doc(route(gwA, "10.1.0.0/16"))), network, 8)
	if err != nil {
		t.Fatal(err)
	}
	if err := Write(path, owner, want); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("mode %v %v", info, err)
	}
	got, err := Read(path, owner, network, 8)
	if err != nil || len(got) != 1 || got[0] != want[0] {
		t.Fatalf("%v %v", got, err)
	}
	if _, err := Read(path, owner+1, network, 8); !errors.Is(err, ErrOwner) {
		t.Fatalf("another owner: %v", err)
	}
	if _, err := Read(path, owner, network, 0); err == nil {
		t.Fatal("read past the limit")
	}
	if err := Write(path, owner, []dataplane.Choice{}); err != nil {
		t.Fatal(err)
	}
	if got, err := Read(path, owner, network, 8); err != nil || len(got) != 0 {
		t.Fatalf("emptied: %v %v", got, err)
	}
	if entries, err := os.ReadDir(filepath.Dir(path)); err != nil || len(entries) != 1 {
		t.Fatalf("writes left files behind: %v %v", entries, err)
	}
}

func TestReadRefuses(t *testing.T) {
	path, owner := setup(t)
	write := func(text string, mode os.FileMode) {
		os.Remove(path)
		if err := os.WriteFile(path, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
		os.Chmod(path, mode)
	}
	write(doc(), 0o664)
	if _, err := Read(path, owner, network, 8); !errors.Is(err, ErrOwner) {
		t.Fatalf("group writable: %v", err)
	}
	write(doc()+strings.Repeat(" ", 4096), 0o644)
	if _, err := Read(path, owner, network, 8); !errors.Is(err, ErrFile) {
		t.Fatalf("oversized: %v", err)
	}
	real := filepath.Join(filepath.Dir(path), "real.json")
	os.WriteFile(real, []byte(doc()), 0o644)
	os.Remove(path)
	if err := os.Symlink(real, path); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(path, owner, network, 8); err == nil {
		t.Fatal("followed a symlink")
	}
	os.Remove(path)
	if err := os.Mkdir(path, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(path, owner, network, 8); !errors.Is(err, ErrOwner) {
		t.Fatalf("a directory: %v", err)
	}
	os.Remove(path)
	write(doc(), 0o644)
	os.Chmod(filepath.Dir(path), 0o777)
	if _, err := Read(path, owner, network, 8); !errors.Is(err, ErrOwner) {
		t.Fatalf("a world-writable directory: %v", err)
	}
	if err := Write(path, owner, nil); !errors.Is(err, ErrOwner) {
		t.Fatalf("wrote into a world-writable directory: %v", err)
	}
	os.Chmod(filepath.Dir(path), 0o755)
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(doc(route(gwA, "10.1.0.0/16"), route(gwB, "2001:db8::/32"))))
	f.Add([]byte(doc()))
	f.Fuzz(func(t *testing.T, b []byte) {
		c, err := Parse(b, network, 16)
		if err != nil {
			return
		}
		if dataplane.CheckChoice(network, c, 16) != nil {
			t.Fatal("accepted an invalid choice")
		}
		back, err := Parse(Encode(c), network, 16)
		if err != nil || len(back) != len(c) {
			t.Fatalf("round trip: %v", err)
		}
		for i := range c {
			if back[i] != c[i] {
				t.Fatalf("round trip changed %v to %v", c[i], back[i])
			}
		}
	})
}

func TestWatch(t *testing.T) {
	path, owner := setup(t)
	var errs []error
	w := NewWatch(path, owner, network, 8, true, func(err error) { errs = append(errs, err) })
	if c, gen := w.Choice(); len(c) != 0 || gen != 0 || len(errs) != 0 {
		t.Fatalf("no file: %v %d %v", c, gen, errs)
	}
	one, _ := Parse([]byte(doc(route(gwA, "10.1.0.0/16"))), network, 8)
	if err := Write(path, owner, one); err != nil {
		t.Fatal(err)
	}
	if c, gen := w.Choice(); len(c) != 0 || gen != 0 {
		t.Fatal("read without a notification")
	}
	w.Wake(0)
	c, gen := w.Choice()
	if len(c) != 1 || gen != 1 {
		t.Fatalf("after a notification: %v %d", c, gen)
	}
	w.Wake(0)
	if _, again := w.Choice(); again != gen {
		t.Fatal("the same content moved the counter")
	}
	os.WriteFile(path, []byte("broken"), 0o644)
	w.Wake(0)
	if c, again := w.Choice(); len(c) != 1 || again != gen || len(errs) != 1 {
		t.Fatalf("an invalid file replaced the last valid choice: %v %d %v", c, again, errs)
	}
	if err := Write(path, owner, nil); err != nil {
		t.Fatal(err)
	}
	w.Wake(0)
	if c, again := w.Choice(); len(c) != 0 || again != gen+1 {
		t.Fatalf("emptied: %v %d", c, again)
	}
	if err := Write(path, owner, one); err != nil {
		t.Fatal(err)
	}
	other := NewWatch(path, owner, network, 8, false, func(err error) { errs = append(errs, err) })
	if c, _ := other.Choice(); len(c) != 0 || !errors.Is(errs[len(errs)-1], ErrUnsupported) {
		t.Fatalf("an unsupported system took routes: %v %v", c, errs)
	}
}

func TestTrusted(t *testing.T) {
	for _, c := range []struct {
		name string
		st   unix.Stat_t
		ok   bool
	}{
		{"root's file", unix.Stat_t{Mode: unix.S_IFREG | 0o644}, true},
		{"another owner", unix.Stat_t{Mode: unix.S_IFREG | 0o644, Uid: 1000}, false},
		{"group writable", unix.Stat_t{Mode: unix.S_IFREG | 0o664}, false},
		{"world writable", unix.Stat_t{Mode: unix.S_IFREG | 0o646}, false},
		{"a fifo", unix.Stat_t{Mode: unix.S_IFIFO | 0o644}, false},
	} {
		if trusted(&c.st, 0) != c.ok {
			t.Errorf("%s: got %v", c.name, !c.ok)
		}
	}
}

func TestWatchReportsTheEpochItRead(t *testing.T) {
	path, owner := setup(t)
	w := NewWatch(path, owner, network, 8, true, func(error) {})
	type read struct {
		epoch   byte
		changed bool
	}
	var got []read
	w.OnRead = func(e byte, changed bool) { got = append(got, read{e, changed}) }
	one, _ := Parse([]byte(doc(route(gwA, "10.1.0.0/16"))), network, 8)
	w.Choice()
	if err := Write(path, owner, one); err != nil {
		t.Fatal(err)
	}
	w.Wake(3)
	w.Choice()
	w.Choice()
	w.Wake(4)
	w.Wake(5)
	w.Choice()
	os.WriteFile(path, []byte("broken"), 0o644)
	w.Wake(6)
	w.Choice()
	want := []read{{0, false}, {3, true}, {5, false}}
	if len(got) != len(want) {
		t.Fatalf("%v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("%v, want %v", got, want)
		}
	}
}

func TestWatchRefusesExitWhereUnsupported(t *testing.T) {
	path, owner := setup(t)
	var errs []error
	w := NewWatch(path, owner, network, 8, true, func(err error) { errs = append(errs, err) })
	w.NoExit = true
	exit, err := Parse([]byte(doc(route(gwA, "0.0.0.0/0"), route(gwA, "::/0"))), network, 8)
	if err != nil {
		t.Fatal(err)
	}
	if err := Write(path, owner, exit); err != nil {
		t.Fatal(err)
	}
	w.Wake(1)
	if c, _ := w.Choice(); len(c) != 0 || len(errs) != 1 || !errors.Is(errs[0], ErrNoExit) {
		t.Fatalf("exit taken: %v %v", c, errs)
	}
}

func TestParseCountsBeforeParsingEntries(t *testing.T) {
	bad := route(strings.Repeat("zz", 32), "10.1.0.0/16")
	if _, err := Parse([]byte(doc(bad, bad, bad)), network, 2); !errors.Is(err, dataplane.ErrChoice) {
		t.Fatalf("three entries over a limit of two: %v", err)
	}
}

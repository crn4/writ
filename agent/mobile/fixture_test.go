package mobile

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"

	"github.com/crn4/writ/agent/clock"
	"github.com/crn4/writ/bundle"
	"github.com/crn4/writ/fresh"
)

const dataDirFixture = "testdata/datadir-1"

const fixtureSettings = `{"memory_limit": 0, "procs": 0, "loop": {"tick": "50ms", "sweep": "1s", "step": "1s"}}`

func copyTree(t *testing.T, from, to string) {
	t.Helper()
	err := filepath.WalkDir(from, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(from, path)
		target := filepath.Join(to, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o700)
		}
		if d.Name() == LogFile {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, b, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestPhoneStartsOnTheDataDirOfAnEarlierBuild(t *testing.T) {
	if os.Getenv("WRIT_PHONE_FIXTURE") == "1" {
		b, k := offline(t, 5), newKeys(t)
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, SettingsFile), []byte(fixtureSettings), 0o600); err != nil {
			t.Fatal(err)
		}
		addr := address(t, b, k)
		c, err := start(dir, b, k, netTUN(&addr, nil), conn.NewDefaultBind(), clock.System{})
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(300 * time.Millisecond)
		c.Stop()
		if err := os.RemoveAll(dataDirFixture); err != nil {
			t.Fatal(err)
		}
		copyTree(t, dir, filepath.Join(dataDirFixture, "dir"))
		if err := os.WriteFile(filepath.Join(dataDirFixture, "bundle"), b, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dataDirFixture, "keys"), k, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Skip("the data dir fixture is written")
	}
	b, err := os.ReadFile(filepath.Join(dataDirFixture, "bundle"))
	if err != nil {
		t.Fatal(err)
	}
	k, err := os.ReadFile(filepath.Join(dataDirFixture, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	copyTree(t, filepath.Join(dataDirFixture, "dir"), dir)
	root, err := os.ReadFile(filepath.Join(dir, rootFile))
	if err != nil {
		t.Fatal(err)
	}
	addr := address(t, b, k)
	c, err := start(dir, b, k, netTUN(&addr, nil), conn.NewDefaultBind(), clock.System{})
	if err != nil {
		t.Fatalf("a data dir of an earlier build does not start: %v", err)
	}
	damaged := c.gate.Damaged()
	c.Stop()
	logs, err := os.ReadFile(filepath.Join(dir, LogFile))
	if err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(filepath.Join(dir, rootFile))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(logs), "a new ledger") || damaged || !bytes.Equal(root, after) {
		t.Fatalf("the data dir was not kept: damaged %v, root kept %v\n%s", damaged, bytes.Equal(root, after), logs)
	}
	if _, err := os.Stat(filepath.Join(dir, ledgerDir, "genesis.json")); err != nil {
		t.Fatal(err)
	}
}

func TestPhoneKeepsAChainItFollowed(t *testing.T) {
	const fixture = "testdata/datadir-2"
	b, err := os.ReadFile(filepath.Join(fixture, "bundle"))
	if err != nil {
		t.Fatal(err)
	}
	k, err := os.ReadFile(filepath.Join(fixture, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	copyTree(t, filepath.Join(fixture, "dir"), dir)
	if err := os.WriteFile(filepath.Join(dir, SettingsFile), []byte(fixtureSettings), 0o600); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, rootFile))
	if err != nil {
		t.Fatal(err)
	}
	saved, err := decodeRoot(raw)
	if err != nil || saved.trust.Height < 2 {
		t.Fatalf("the fixture's root: %+v %v", saved.trust, err)
	}
	addr := address(t, b, k)
	c, err := start(dir, b, k, netTUN(&addr, nil), conn.NewDefaultBind(), clock.System{})
	if err != nil {
		t.Fatalf("a data dir that followed a chain does not start: %v", err)
	}
	height, trust, used, granted := c.l.Height(), c.root.trust, c.trust, c.gate.Granted()
	c.Stop()
	logs, err := os.ReadFile(filepath.Join(dir, LogFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"a new ledger", "replaying", "snapshot"} {
		if strings.Contains(string(logs), bad) {
			t.Fatalf("the data dir was not kept (%q):\n%s", bad, logs)
		}
	}
	want, err := os.ReadFile(filepath.Join(fixture, "grant"))
	if err != nil {
		t.Fatal(err)
	}
	st, err := fresh.DecodeRuleState(must(os.ReadFile(filepath.Join(fixture, "dir", freshFile))))
	if got := fmt.Sprintf("%d %d\n", st.Grant.Height, st.Grant.Time); err != nil || !st.Grant.OK || got != string(want) || granted != st.Grant.Time {
		t.Fatalf("the saved grant read as %q (the gate's at %d), written as %q: %v", got, granted, want, err)
	}
	if height != uint64(saved.trust.Height) || trust != saved.trust || used != saved.trust {
		t.Fatalf("height %d, root %+v, trusted %+v; want the saved %+v", height, trust, used, saved.trust)
	}
	bundled, err := bundle.Parse(b)
	if err != nil || uint64(saved.trust.Height) <= bundled.TrustHeight {
		t.Fatalf("the fixture's head %d is not above the package's trusted block: %v", saved.trust.Height, err)
	}
}

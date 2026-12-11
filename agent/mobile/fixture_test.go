package mobile

import (
	"bytes"
	"errors"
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
	"github.com/crn4/writ/follow"
	"github.com/crn4/writ/fresh"
)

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
		if d.Name() == LogFile || d.Name() == SettingsFile {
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

type fixtureClock struct{}

var fixtureStart = time.Now()

func (fixtureClock) Seconds() (uint64, error) {
	return 1_000_000_000 + uint64(time.Since(fixtureStart)/time.Second), nil
}

func (fixtureClock) Boot() (fresh.BootID, error) { return fresh.BootID{0x77, 0x72, 0x69, 0x74}, nil }

func nextFixtureDir(t *testing.T) string {
	t.Helper()
	for i := 1; ; i++ {
		dir := fmt.Sprintf("testdata/datadir-%d", i)
		if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
			return dir
		}
	}
}

func TestPhoneStartsOnTheDataDirOfAnEarlierBuild(t *testing.T) {
	if os.Getenv("WRIT_PHONE_FIXTURE") == "offline" {
		b, k := offline(t, 5), newKeys(t)
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, SettingsFile), []byte(fixtureSettings), 0o600); err != nil {
			t.Fatal(err)
		}
		addr := address(t, b, k)
		c, err := start(dir, b, k, netTUN(&addr, nil), conn.NewDefaultBind(), fixtureClock{})
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(300 * time.Millisecond)
		c.Stop()
		out := nextFixtureDir(t)
		copyTree(t, dir, filepath.Join(out, "dir"))
		if err := os.WriteFile(filepath.Join(out, "bundle"), b, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(out, "keys"), k, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Skip("the data dir fixture is written")
	}
	fixtures := allFixtures(t)
	for _, fixture := range fixtures {
		t.Run(filepath.Base(fixture), func(t *testing.T) { startsOn(t, fixture) })
	}
}

func allFixtures(t *testing.T) []string {
	t.Helper()
	fixtures, err := filepath.Glob("testdata/datadir-*")
	if err != nil || len(fixtures) < 2 {
		t.Fatalf("phone data directory fixtures: %v %v", fixtures, err)
	}
	return fixtures
}

func startsOn(t *testing.T, fixture string) {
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
	root, err := os.ReadFile(filepath.Join(dir, rootFile))
	if err != nil {
		t.Fatal(err)
	}
	addr := address(t, b, k)
	c, err := start(dir, b, k, netTUN(&addr, nil), conn.NewDefaultBind(), clock.System{})
	if err != nil {
		t.Fatalf("a data dir of an earlier build does not start: %v", err)
	}
	damaged := c.Gate.Damaged()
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
	chains := 0
	for _, fixture := range allFixtures(t) {
		if _, err := os.Stat(filepath.Join(fixture, "grant")); err != nil {
			continue
		}
		chains++
		t.Run(filepath.Base(fixture), func(t *testing.T) { keepsChain(t, fixture) })
	}
	if chains == 0 {
		t.Fatal("no fixture of a phone that followed a chain")
	}
}

func keepsChain(t *testing.T, fixture string) {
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
	height, trust, used, granted := c.l.Height(), c.root.trust, c.trust, c.Gate.Granted()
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
	if blocks, err := os.Stat(filepath.Join(dir, ledgerDir, "blocks")); err != nil || blocks.Size() == 0 {
		t.Fatalf("the fixture has no blocks of its own above its snapshot: %v", err)
	}
	if height != uint64(saved.trust.Height) || trust != saved.trust || used != saved.trust {
		t.Fatalf("height %d, root %+v, trusted %+v; want the saved %+v", height, trust, used, saved.trust)
	}
	bundled, err := bundle.Parse(b)
	if err != nil || uint64(saved.trust.Height) <= bundled.TrustHeight {
		t.Fatalf("the fixture's head %d is not above the package's trusted block: %v", saved.trust.Height, err)
	}
}

func TestPhoneKeepsNoTrustedBlockAfterAFailedSnapshot(t *testing.T) {
	b, k := offline(t, 5), newKeys(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, SettingsFile), []byte(fixtureSettings), 0o600); err != nil {
		t.Fatal(err)
	}
	addr := address(t, b, k)
	if _, err := start(dir, b, k, netTUN(&addr, nil), conn.NewDefaultBind(), clock.System{}); !errors.Is(err, follow.ErrBusy) {
		t.Fatalf("a start whose anchors gave no snapshot: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, ledgerDir)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a failed snapshot left a ledger: %v", err)
	}
	if raw, err := os.ReadFile(filepath.Join(dir, rootFile)); err == nil {
		if r, err := decodeRoot(raw); err != nil || r.trust.Height != 0 {
			t.Fatalf("a failed snapshot left a trusted block %+v: %v", r.trust, err)
		}
	}
}

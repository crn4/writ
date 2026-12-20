package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crn4/writ/cli/tint"
	"github.com/crn4/writ/draft"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/op"
)

func TestHandoverInOneBlock(t *testing.T) {
	s := newShell(t, "a", "b", "n1")
	s.grant("root", "", "a", adminCaps, 2, "6d")
	s.grant("root", "", "b", adminCaps, 2, "6d")
	s.block("dev block")
	s.enroll("a", "root:1", "n1", "t1", "t1")
	s.block("dev block")
	s.op("revoke-era -as a -target root:1", "a")
	out := s.run("op adopt -as b -era root:2 -facts a:1.0,a:1.1")
	if !strings.Contains(out, "after the 1 revokes ready") || !strings.Contains(out, "node key") {
		t.Fatalf("adopt display:\n%s", out)
	}
	s.run("sign b:1 -key b")
	out = s.block("dev block")
	if strings.Count(out, " applied\n") != 2 {
		t.Fatalf("revoke and adopt must land in one block:\n%s", out)
	}
	if l := s.ledger(); !s.inForce(l, "a:1.0") {
		t.Fatal("the adopted node must stay in force")
	}
	if _, err := s.exec("op adopt -as b -era root:2 -eras root:2"); err == nil || !strings.Contains(err.Error(), "not an orphan") {
		t.Fatalf("adopt of a live era: %v", err)
	}
}

func TestStrandedQueue(t *testing.T) {
	s := newShell(t, "a", "n1", "n2", "n3")
	s.grant("root", "", "a", adminCaps, 1, "6d")
	s.block("dev block")
	s.enroll("a", "root:1", "n1", "t1", "")
	s.enroll("a", "root:1", "n2", "t1", "")
	s.op("enroll -as a -era root:1 -node n3 -wg "+s.wgKey()+" -name n3 -area t1", "a")
	out := s.run("dev block")
	if !strings.Contains(out, "a:1 applied") || !strings.Contains(out, "a:2 rejected") || !strings.Contains(out, "a:3 waits for signatures") {
		t.Fatalf("first block:\n%s", out)
	}
	s.run("sign a:3 -key n3")
	out = s.run("dev block")
	if !strings.Contains(out, "a:2 rejected") || !strings.Contains(out, "a:3 not applied: a:2 was rejected") {
		t.Fatalf("second block:\n%s", out)
	}
	if _, err := s.exec("queue drop a:2"); err == nil || !strings.Contains(err.Error(), "-later") {
		t.Fatalf("drop in the middle: %v", err)
	}
	out = s.run("queue drop a:2 -later")
	if !strings.Contains(out, "dropped a:2") || !strings.Contains(out, "dropped a:3") {
		t.Fatalf("drop -later:\n%s", out)
	}
	if ref := s.op("retire -as a -era root:1 -node a:1.0", "a"); ref != "a:2" {
		t.Fatalf("the counter after the drop: %s", ref)
	}
	id, _ := s.e.id("a")
	dir := filepath.Join(s.e.Config.Queue(), fmt.Sprintf("%x", id[:]))
	stale := filepath.Join(dir, "1.draft")
	b, _ := os.ReadFile(filepath.Join(dir, "2.draft"))
	if err := os.WriteFile(stale, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if out := s.run("queue"); !strings.Contains(out, "a:1 unreadable") {
		t.Fatalf("a draft under a wrong name:\n%s", out)
	}
	os.Remove(stale)
	out = s.run("dev block")
	if !strings.Contains(out, "a:2 applied") {
		t.Fatalf("after the repair:\n%s", out)
	}
}

func TestRangesAreChecked(t *testing.T) {
	s := newShell(t, "a", "b")
	for _, cmd := range []string{
		"op grant -as root -subject a -label a -caps grant:t1 -limit 4294967296 -term 1d",
		"op grant -as root -subject a -label a -caps grant:t1 -limit 1 -facts 4294967296 -term 1d",
		"op grant -as root -subject a -label a -caps grant:t1 -limit 429496730 -term 1d",
		"op root-keys -as root -keys a,b -threshold 256",
	} {
		if _, err := s.exec(cmd); !errors.Is(err, ErrValue) {
			t.Fatalf("%s: %v", cmd, err)
		}
	}
	c := s.e.Config
	c.Home = t.TempDir()
	s.e.Config = c
	s.run("key new r")
	if _, err := s.exec("dev init -root r -anchor r -threshold 257"); !errors.Is(err, ErrValue) {
		t.Fatalf("threshold 257: %v", err)
	}
}

func TestReplaceAndOtherKinds(t *testing.T) {
	s := newShell(t, "a", "old", "new", "gw")
	s.grant("root", "", "a", adminCaps, 3, "6d")
	s.block("dev block")
	s.enroll("a", "root:1", "old", "t1", "t1")
	s.enroll("a", "root:1", "gw", "t1", "")
	s.block("dev block")
	out := s.run(fmt.Sprintf("op enroll -as a -era root:1 -node new -wg %s -name old -area t1 -replace a:1.0 -transfer", s.wgKey()))
	if !strings.Contains(out, "replaces a:1.0, transfer of the name and address true") || !strings.Contains(out, "old              missing") {
		t.Fatalf("replacement draft:\n%s", out)
	}
	for _, k := range []string{"a", "new", "old"} {
		s.run("sign a:3 -key " + k)
	}
	s.block("dev block")
	s.op("tag -as a -era root:1 -node a:3.0 -tag t1", "a")
	s.op("route -as a -era root:1 -node a:2.0 -prefixes 10.1.0.0/16", "a")
	s.op("extend -as root -target root:1 -term 9d", "root-key")
	s.block("dev block")
	l := s.ledger()
	if !s.inForce(l, "a:3.0") || s.inForce(l, "a:1.0") || !s.inForce(l, "a:4.0") || !s.inForce(l, "a:5.0") {
		t.Fatal("replacement, tag or route")
	}
	s.op("retract -as a -era root:1 -facts a:4.0", "a")
	s.op("retire -as a -era root:1 -node a:2.0", "a")
	s.block("dev block")
	if l := s.ledger(); s.inForce(l, "a:4.0") || s.inForce(l, "a:2.0") || s.inForce(l, "a:5.0") {
		t.Fatal("retract or retire")
	}
	id, _ := s.e.id("a")
	s.op(fmt.Sprintf("tag -as a -era root:1 -node %x:3.0 -tag t2/x", id[:]), "a")
}

func TestSignShowsBeforeThePassphrase(t *testing.T) {
	s := newShell(t, "a", "b")
	asked := 0
	s.e.Passphrase = func(string, bool) ([]byte, error) { asked++; return []byte("pw"), nil }
	s.run("op grant -as root -subject a -label alice -caps enroll:t1/* -limit 2 -term 6d")
	if _, err := s.exec("sign root:1 -key b"); !errors.Is(err, draft.ErrNotSlot) || asked != 0 {
		t.Fatalf("a stranger was asked for the passphrase: %v, %d", err, asked)
	}
	s.e.Passphrase = func(string, bool) ([]byte, error) {
		asked++
		if !strings.Contains(s.out.String(), "subject a (new subject alice)") || !strings.Contains(s.out.String(), "caps enroll:t1/*") {
			t.Fatalf("passphrase asked before the operation was shown:\n%s", s.out.String())
		}
		return []byte("pw"), nil
	}
	s.run("sign root:1 -key a")
	if asked != 1 {
		t.Fatal("no passphrase asked")
	}
}

func TestRootCeremony(t *testing.T) {
	s := newShell(t, "r2", "r3", "r4", "r5", "r6", "r7")
	s.op("root-keys -as root -keys r2,r3,r4 -threshold 2", "root-key", "r2", "r3", "r4")
	s.block("dev block")
	ref := s.op("root-keys -as root -keys r5,r6,r7 -threshold 2", "r5", "r6", "r7", "r2")
	if out := s.run("sign " + ref + " -key r4"); !strings.Contains(out, "root signatures 2 of 2") {
		t.Fatalf("two root signatures:\n%s", out)
	}
	if _, err := s.exec("sign " + ref + " -key r3"); !errors.Is(err, draft.ErrEnough) {
		t.Fatalf("a third root signature: %v", err)
	}
	s.block("dev block")
	roots, threshold := s.ledger().State().Root()
	if len(roots) != 3 || threshold != 2 {
		t.Fatalf("root keys %d, threshold %d", len(roots), threshold)
	}
	s.op("root-keys -as root -keys r2,r3,r4 -threshold 2", "r2", "r3", "r4")
	if _, err := s.exec("sign root:3 -key root-key"); !errors.Is(err, draft.ErrNotSlot) {
		t.Fatalf("the retired root key signs: %v", err)
	}
}

func TestRecentIssueIsHighlighted(t *testing.T) {
	for _, c := range []struct {
		name   string
		window uint64
		want   bool
	}{
		{"within", 7 * 86400, true},
		{"before", 1800, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newShell(t, "a", "b", "u")
			cfg := s.e.Config
			cfg.RecentIssue = c.window
			s.e.Config = cfg
			s.grant("root", "", "a", adminCaps, 2, "6d")
			s.grant("root", "", "b", adminCaps, 2, "6d")
			s.block("dev block")
			issuer := "a"
			s.grant(issuer, "root:1", "u", "enroll-own:t1/*,rule:t1/*", 2, "5d")
			s.block("dev block")
			s.run("dev tick 1h")
			s.op("revoke-subject -as root -subject "+issuer, "root-key")
			era := issuer + ":1"
			if out := s.run("op adopt -as b -era root:2 -eras " + era); strings.Contains(out, "before its author's subject was revoked") != c.want {
				t.Fatalf("adopt display before the revoke lands:\n%s", out)
			}
			s.run("queue drop b:1")
			s.block("dev block")
			if out := s.run("dev orphans"); strings.Contains(out, "before its author's subject was revoked") != c.want {
				t.Fatalf("dev orphans:\n%s", out)
			}
			if out := s.run("op adopt -as b -era root:2 -eras " + era); strings.Contains(out, "before its author's subject was revoked") != c.want {
				t.Fatalf("adopt display after the revoke:\n%s", out)
			}
			s.run("sign b:1 -key b")
			if out := s.block("dev block"); !strings.Contains(out, "b:1 applied") {
				t.Fatalf("adopt:\n%s", out)
			}
		})
	}
}

func TestRecentIssueCountsFromTheRevocationThatOrphaned(t *testing.T) {
	s := newShell(t, "a", "b", "n1")
	s.grant("root", "", "a", adminCaps, 2, "30d")
	s.grant("root", "", "b", adminCaps, 2, "30d")
	s.block("dev block")
	s.enroll("a", "root:1", "n1", "t1", "")
	s.block("dev block")
	s.run("dev tick 1h")
	s.op("revoke-subject -as root -subject a", "root-key")
	s.block("dev block")
	s.op("adopt -as b -era root:2 -facts a:1.0", "b")
	s.block("dev block")
	s.run("dev tick 8d")
	s.op("revoke-subject -as root -subject b", "root-key")
	s.block("dev block")
	out := s.run("dev orphans")
	line := ""
	for l := range strings.Lines(out) {
		if strings.Contains(l, "a:1") {
			line = l
		}
	}
	if line == "" || strings.Contains(line, "before its author's subject was revoked") {
		t.Fatalf("a node issued an hour before its issuer's revocation, adopted, and orphaned again eight days later:\n%s", out)
	}
}

func TestColouredStatusesKeepTheirWords(t *testing.T) {
	s := newShell(t, "a", "b", "n1", "u")
	both := func(cmd string) string {
		t.Helper()
		s.e.Paint = tint.Painter{}
		plain := s.run(cmd)
		s.e.Paint = tint.New(tint.Basic)
		coloured := s.run(cmd)
		s.e.Paint = tint.Painter{}
		if strip(coloured) != plain || strings.Contains(plain, "\x1b[") {
			t.Fatalf("%s: colour changed the words or leaked into plain output:\n%s\n%s", cmd, plain, strip(coloured))
		}
		return coloured
	}
	has := func(out string, code, word string) {
		t.Helper()
		if !strings.Contains(out, code+word+"\x1b[0m") {
			t.Fatalf("%q is not painted %q:\n%q", word, code, out)
		}
	}
	green, yellow, red, dim := "\x1b[32m", "\x1b[33m", "\x1b[31m", "\x1b[2m"
	s.grant("root", "", "a", adminCaps, 2, "30d")
	s.grant("root", "", "b", adminCaps, 2, "30d")
	s.e.Paint = tint.New(tint.Basic)
	out := s.block("dev block")
	s.e.Paint = tint.Painter{}
	has(out, green, "applied")
	s.enroll("a", "root:1", "n1", "t1", "")
	s.block("dev block")
	ref := s.op("grant -as a -era root:1 -subject u -label u -caps enroll-own:t1/* -limit 1 -term 5d", "a")
	q := both("queue")
	has(q, green, "signed")
	has(q, yellow, "missing")
	has(q, yellow, "waits for signatures")
	s.run("sign " + ref + " -key u")
	s.block("dev block")
	s.run("dev tick 1h")
	s.op("revoke-subject -as root -subject a", "root-key")
	s.block("dev block")
	show := both("dev show")
	if !strings.Contains(show, red+"revoked at ") {
		t.Fatalf("revoked is not red:\n%q", show)
	}
	has(show, green, "active")
	has(show, yellow, "orphan")
	has(both("dev orphans"), red, "issued less than 168h0m0s before its author's subject was revoked")
	s.e.Paint = tint.New(tint.Basic)
	adopt := s.run("op adopt -as b -era root:2 -facts a:1.0")
	s.e.Paint = tint.Painter{}
	has(adopt, red, "issued less than 168h0m0s before its author's subject was revoked")
	if !strings.Contains(strip(adopt), "issued less than 168h0m0s before its author's subject was revoked: check whom and when it was issued") {
		t.Fatalf("the warning's words:\n%s", strip(adopt))
	}
	s.run("queue drop b:1")
	s.run("dev tick 30d")
	has(both("dev show"), dim, "dead")
}

func strip(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == 0x1b {
			for i < len(s) && s[i] != 'm' {
				i++
			}
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func TestUnnamedKeyPrintsAsAReference(t *testing.T) {
	s := newShell(t, "a")
	var id op.KeyID
	id[0], id[31] = 0xab, 0xcd
	got, err := s.e.id(s.e.nameOf(id))
	if err != nil || got != id {
		t.Fatalf("%s: %x %v", s.e.nameOf(id), got, err)
	}
}

func TestShowListsAnchors(t *testing.T) {
	s := newShell(t)
	c := s.e.Config
	c.Home = t.TempDir()
	s.e.Config = c
	for _, k := range []string{"root-key", "f1", "f2", "f3", "f4"} {
		s.run("key new " + k)
	}
	s.run(fmt.Sprintf("dev init -root root-key -anchor f1,f2,f3,f4 -time %d", genesisTime))
	out := s.run("dev show")
	if strings.Count(out, "\nanchor ") != 4 || !strings.Contains(out, " freshness f3\n") {
		t.Fatalf("dev show:\n%s", out)
	}
	_, rest, _ := strings.Cut(out, "\nanchor ")
	old, _, _ := strings.Cut(rest, ":")
	s.op("anchor-set -as root -remove "+old, "root-key")
	s.block("dev block")
	if out := s.run("dev show"); strings.Contains(out, old) || strings.Count(out, "\nanchor ") != 3 {
		t.Fatalf("after the anchor set:\n%s", out)
	}
}

func TestShowEraIssuedByRootEra(t *testing.T) {
	s := newShell(t, "a", "u")
	s.grant("root", "", "a", adminCaps, 2, "6d")
	s.block("dev block")
	s.grant("a", "root:1", "u", "enroll-own:t1/*", 1, "5d")
	s.block("dev block")
	if out := s.run("dev show"); !strings.Contains(out, "era a:1 subject u issuer root:1 ") {
		t.Fatalf("dev show:\n%s", out)
	}
}

func TestRouteWithDNS(t *testing.T) {
	s := newShell(t, "a", "gw")
	s.grant("root", "", "a", adminCaps, 3, "6d")
	s.block("dev block")
	s.enroll("a", "root:1", "gw", "t1", "")
	s.block("dev block")
	out := s.run("op route -as a -era root:1 -node a:1.0 -prefixes 10.0.0.0/8,fd10::/16 -dns 10.15.12.100,fd10::53")
	if !strings.Contains(out, "route 10.0.0.0/8,fd10::/16 via a:1.0") || !strings.Contains(out, "dns 10.15.12.100,fd10::53") {
		t.Fatalf("draft:\n%s", out)
	}
	s.run("sign a:2 -key a")
	s.block("dev block")
	l := s.ledger()
	f := s.fact(l, "a:2.0")
	if !s.inForce(l, "a:2.0") || l.State().RouteDNS(f).Len() != 2 {
		t.Fatal("the Route with DNS servers is not in force")
	}
	if out := s.run("op route -as a -era root:1 -node a:1.0 -prefixes 10.0.0.0/8 -dns 172.16.0.53"); !strings.Contains(out, "queued") {
		t.Fatalf("draft:\n%s", out)
	}
	s.run("sign a:3 -key a")
	if out := s.run("dev block"); !strings.Contains(out, "rejected") {
		t.Fatalf("a DNS server outside the prefixes:\n%s", out)
	}
	for _, bad := range []string{"10.0.0.1,10.0.0.2,10.0.0.3,10.0.0.4,10.0.0.5", "10.0.0.1/32", "::ffff:10.0.0.1", "fe80::1%en0", "x", "10.0.0.1,10.0.0.1"} {
		if _, err := s.exec("op route -as a -era root:1 -node a:1.0 -prefixes 10.0.0.0/8 -dns " + bad); !errors.Is(err, ErrValue) {
			t.Errorf("-dns %s: %v", bad, err)
		}
	}
}

func TestAdoptWarning(t *testing.T) {
	s := newShell(t)
	week := s.e.Config.RecentIssue
	for _, c := range []struct {
		name string
		o    ledger.Orphan
		says string
	}{
		{"issued just before the revocation", ledger.Orphan{Known: true, Introduced: ledger.Included{Time: 1000}, RevokedAt: 1000 + week - 1}, "issued less than"},
		{"issued long before", ledger.Orphan{Known: true, Introduced: ledger.Included{Time: 1000}, RevokedAt: 1000 + week + 1}, ""},
		{"unknown issue, author revoked", ledger.Orphan{RevokedAt: 5000}, "does not know when"},
		{"unknown issue, author not revoked", ledger.Orphan{}, ""},
	} {
		got := s.e.adoptWarning(&c.o)
		if c.says == "" && got != "" || c.says != "" && !strings.Contains(got, c.says) {
			t.Errorf("%s: %q", c.name, got)
		}
		var out strings.Builder
		s.e.Out = &out
		s.e.orphanLine(&c.o)
		if c.says == "" && strings.Contains(out.String(), "issued") || !strings.Contains(out.String(), c.says) {
			t.Errorf("%s: dev orphans %q", c.name, out.String())
		}
	}
}

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRevokesFirst(t *testing.T) {
	s := newShell(t, "a", "b")
	s.grant("root", "", "a", adminCaps, 2, "6d")
	s.grant("root", "", "b", adminCaps, 2, "6d")
	s.block("dev block")
	var kept, keptAt string
	for _, c := range []struct {
		name string
		step func()
		want string
	}{
		{"an empty queue", func() {}, ""},
		{"a counter operation", func() { s.op("grant -as a -subject b -label b2 -caps grant:t1 -limit 1 -term 1d", "a", "b") }, ""},
		{"a Revoke waiting for signatures", func() { s.run("op revoke-subject -as root -subject b") }, ""},
		{"the Revoke signed", func() {
			s.run("sign " + revokeRef(t, s, "root") + " -key root-key")
			files, err := filepath.Glob(filepath.Join(s.e.Config.Queue(), "root", "revoke-*"))
			if err != nil || len(files) != 1 {
				t.Fatalf("queued Revokes %q: %v", files, err)
			}
			raw, err := os.ReadFile(files[0])
			if err != nil {
				t.Fatal(err)
			}
			kept, keptAt = string(raw), files[0]
		}, "the Revoke root:revoke-"},
		{"the Revoke applied", func() { s.run("dev block") }, ""},
		{"the Revoke applied and still queued", func() {
			if err := os.WriteFile(keptAt, []byte(kept), 0o600); err != nil {
				t.Fatal(err)
			}
		}, ""},
		{"another author's Revoke signed", func() { s.op("revoke-era -as a -target root:1", "a") }, "the Revoke a:revoke-"},
	} {
		c.step()
		err := s.e.revokesFirst(s.ledger())
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "send it first with writ chain submit, or drop it with writ queue drop ")) {
			t.Fatalf("%s: %v", c.name, err)
		}
	}
}

func TestRevokesFirstNamesAnExpiredRevoke(t *testing.T) {
	s := newShell(t, "a")
	f := s.asChain(t, chainJSON(nowhere, nowhere+"2"))
	a := commits
	srv := rpcServerAs(t, s, "anchor", f, &a)
	writeChain(t, s, chainJSON(srv.URL, nowhere))
	s.op(grantCmd, "root-key", "a")
	s.run("chain submit")
	ref := s.op("revoke-subject -as root -subject a", "root-key")
	if err := s.e.revokesFirst(s.ledger()); err == nil || !strings.Contains(err.Error(), "send it first with writ chain submit, or drop it with writ queue drop "+ref) {
		t.Fatalf("in force: %v", err)
	}
	f.blank, f.step = 1, 8*86400
	s.run("chain sync")
	a = rejects
	s.run("chain submit")
	if err := s.e.revokesFirst(s.ledger()); err == nil || !strings.Contains(err.Error(), "has expired (its NotAfter has passed): draft the Revoke again, then drop this one with writ queue drop "+ref) {
		t.Fatalf("expired: %v", err)
	}
	s.run("queue drop " + ref)
	if err := s.e.revokesFirst(s.ledger()); err != nil {
		t.Fatalf("dropped: %v", err)
	}
}

func revokeRef(t *testing.T, s *shell, author string) string {
	t.Helper()
	for _, f := range strings.Fields(s.run("queue")) {
		if strings.HasPrefix(f, author+":revoke-") {
			return strings.TrimSuffix(f, ":")
		}
	}
	t.Fatalf("no Revoke of %s queued:\n%s", author, s.run("queue"))
	return ""
}

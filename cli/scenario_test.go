package cli

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/crn4/writ/config"
	"github.com/crn4/writ/keyfile"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

const genesisTime = 1_800_000_000

const adminCaps = "grant:t1/*,enroll:t1/*,invite:t1/*,rule:t1/*,route:t1/*,enroll-own:t1/*,route-own"

type shell struct {
	t   *testing.T
	e   *Env
	out bytes.Buffer
	wg  int
}

func newShell(t *testing.T, keys ...string) *shell {
	c := config.Default(t.TempDir())
	c.KDF = keyfile.KDF{Time: 1, MemoryKiB: 8 << 10, Threads: 1}
	s := &shell{t: t}
	s.e = &Env{Config: c, Out: &s.out, Rand: rand.Reader, Now: func() uint64 { return genesisTime },
		Passphrase: func(string, bool) ([]byte, error) { return []byte("pw"), nil }}
	for _, k := range append([]string{"root", "anchor"}, keys...) {
		name := k
		if k == "root" {
			name = "root-key"
		}
		s.run("key new " + name)
	}
	s.run(fmt.Sprintf("dev init -root root-key -anchor anchor -time %d", genesisTime))
	return s
}

func (s *shell) exec(cmd string) (string, error) {
	s.out.Reset()
	err := Run(s.e, strings.Fields(cmd))
	return s.out.String(), err
}

func (s *shell) run(cmd string) string {
	s.t.Helper()
	out, err := s.exec(cmd)
	if err != nil {
		s.t.Fatalf("%s: %v\n%s", cmd, err, out)
	}
	return out
}

var queued = regexp.MustCompile(`queued (\S+)`)

func (s *shell) op(cmd string, signers ...string) string {
	s.t.Helper()
	m := queued.FindStringSubmatch(s.run("op " + cmd))
	if m == nil {
		s.t.Fatalf("op %s: nothing queued", cmd)
	}
	for _, k := range signers {
		s.run("sign " + m[1] + " -key " + k)
	}
	return m[1]
}

func (s *shell) block(cmd string) string {
	s.t.Helper()
	out := s.run(cmd)
	if strings.Contains(out, "rejected") || strings.Contains(out, "waits") {
		s.t.Fatalf("%s:\n%s", cmd, out)
	}
	return out
}

func (s *shell) wgKey() string {
	s.wg++
	return fmt.Sprintf("%064x", s.wg)
}

func (s *shell) grant(author, era, subject, caps string, limit int, term string, guards ...string) string {
	cmd := fmt.Sprintf("grant -as %s -subject %s -label %s -caps %s -limit %d -term %s", author, subject, subject, caps, limit, term)
	if era != "" {
		cmd += " -era " + era
	}
	if len(guards) > 0 {
		cmd += " -guards " + strings.Join(guards, ",")
	}
	signer := author
	if author == "root" {
		signer = "root-key"
	}
	return s.op(cmd, signer, subject)
}

func (s *shell) enroll(author, era, node, area string, tags string) string {
	where := "-personal"
	if area != "" {
		where = "-area " + area
	}
	cmd := fmt.Sprintf("enroll -as %s -era %s -node %s -wg %s -name %s %s", author, era, node, s.wgKey(), node, where)
	if tags != "" {
		cmd += " -tags " + tags
	}
	return s.op(cmd, author, node)
}

func (s *shell) ledger() *ledger.Ledger {
	s.t.Helper()
	l, err := s.e.ledger()
	if err != nil {
		s.t.Fatal(err)
	}
	return l
}

func (s *shell) fact(l *ledger.Ledger, ref string) state.FID {
	s.t.Helper()
	r, err := s.e.factRef(ref)
	if err != nil {
		s.t.Fatal(err)
	}
	f, ok := l.State().FactByRef(r)
	if !ok {
		s.t.Fatalf("no fact %s", ref)
	}
	return f
}

func (s *shell) inForce(l *ledger.Ledger, ref string) bool {
	return l.State().FactInForce(s.fact(l, ref), l.Time())
}

func ssh(l *ledger.Ledger, from, to state.FID) bool {
	return l.Chain().Table().Permitted(from, to, op.ProtoTCP, 22)
}

func TestHandover(t *testing.T) {
	s := newShell(t, "a", "b", "n2", "n4")
	s.grant("root", "", "a", adminCaps, 2, "6d")
	s.grant("root", "", "b", adminCaps, 2, "6d")
	s.block("dev block")
	s.enroll("a", "root:1", "n2", "t1", "t1")
	s.enroll("a", "root:1", "n4", "t1", "t1")
	s.op("allow -as a -era root:1 -from t1 -to t1 -ports tcp:22", "a")
	s.block("dev block")
	s.op("revoke-era -as a -target root:1", "a")
	s.block("dev block")
	out := s.run("op adopt -as b -era root:2 -facts a:1.0,a:1.1,a:2.0,a:2.1,a:3.0")
	if !strings.Contains(out, "adopt node .0 by a:1 (a): introduced") || !strings.Contains(out, "orphan since") {
		t.Fatalf("adopt must show the author and times first:\n%s", out)
	}
	s.run("sign b:1 -key b")
	s.block("dev block")
	l := s.ledger()
	n2, n4 := s.fact(l, "a:1.0"), s.fact(l, "a:2.0")
	if !ssh(l, n2, n4) || !ssh(l, n4, n2) {
		t.Fatal("the flows must survive the handover")
	}
}

func TestGuard(t *testing.T) {
	s := newShell(t, "a", "b", "honest", "thief")
	s.grant("root", "", "b", adminCaps, 2, "6d")
	s.grant("root", "", "a", adminCaps, 2, "6d", "b")
	s.block("dev block")
	s.enroll("a", "root:2", "honest", "t1", "t1")
	s.enroll("a", "root:2", "thief", "t1", "t1")
	s.op("allow -as a -era root:2 -from t1 -to t1 -ports tcp:22", "a")
	s.block("dev block")
	s.op("revoke-era -as b -target root:2", "b")
	s.op("revoke-subject -as root -subject a", "root-key")
	s.block("dev block")
	s.op("adopt -as b -era root:1 -facts a:1.0,a:1.1", "b")
	s.block("dev block")
	l := s.ledger()
	if !s.inForce(l, "a:1.0") || s.inForce(l, "a:2.0") {
		t.Fatal("only the adopted node must be in force")
	}
	if ssh(l, s.fact(l, "a:1.0"), s.fact(l, "a:2.0")) || ssh(l, s.fact(l, "a:2.0"), s.fact(l, "a:1.0")) {
		t.Fatal("the thief's allow must be gone")
	}
}

func TestForgottenRenewal(t *testing.T) {
	s := newShell(t, "a", "u", "phone")
	s.grant("root", "", "a", adminCaps, 2, "3d")
	s.block("dev block")
	s.grant("a", "root:1", "u", "enroll-own:t1/*,rule:t1/*", 1, "3d")
	s.block("dev block")
	s.enroll("u", "a:1", "phone", "", "t1")
	s.block("dev block")
	s.block("dev tick 3d")
	l := s.ledger()
	if s.inForce(l, "u:1.0") {
		t.Fatal("the phone must be out of force after the terms")
	}
	s.op("grant -as root -subject a -caps "+adminCaps+" -limit 2 -term 9d", "root-key", "a")
	s.block("dev block")
	s.op("grant -as a -era root:2 -subject u -caps enroll-own:t1/*,rule:t1/* -limit 1 -term 8d", "a", "u")
	s.block("dev block")
	s.op("adopt -as u -era a:2 -facts u:1.0,u:1.1", "u")
	s.block("dev block")
	if l := s.ledger(); !s.inForce(l, "u:1.0") || !s.inForce(l, "u:1.1") {
		t.Fatal("the adopted phone and its tag must be in force")
	}
}

func TestInviteForCI(t *testing.T) {
	s := newShell(t, "a", "ci", "c1", "c2")
	s.grant("root", "", "a", adminCaps, 2, "6d")
	s.block("dev block")
	s.op("invite -as a -era root:1 -key ci -owner t1 -tags t1 -uses 2", "a", "ci")
	s.block("dev block")
	s.op("enroll-invite -invite ci -node c1 -wg "+s.wgKey()+" -name c1", "ci", "c1")
	s.block("dev block")
	if l := s.ledger(); !s.inForce(l, "ci:1.0") {
		t.Fatal("the CI node must be in force")
	}
	s.op("revoke-era -as root -target root:1", "root-key")
	s.block("dev block")
	if l := s.ledger(); s.inForce(l, "ci:1.0") {
		t.Fatal("the CI node must end with the era")
	}
	s.op("enroll-invite -invite ci -node c2 -wg "+s.wgKey()+" -name c2", "ci", "c2")
	if out := s.run("dev block"); !strings.Contains(out, "rejected") {
		t.Fatalf("the invite must be dead:\n%s", out)
	}
}

func TestForgottenAdminRenewal(t *testing.T) {
	s := newShell(t, "a", "u", "phone", "server")
	s.grant("root", "", "a", adminCaps, 2, "3d")
	s.block("dev block")
	s.grant("a", "root:1", "u", "enroll-own:t1/*,rule:t1/*", 1, "6d")
	s.block("dev block")
	s.enroll("u", "a:1", "phone", "", "t1")
	s.enroll("a", "root:1", "server", "t1", "t1")
	s.op("allow -as u -era a:1 -from t1 -to @u -ports tcp:22", "u")
	s.block("dev block")
	s.block("dev tick 3d")
	if out := s.run("dev orphans"); !strings.Contains(out, "era a:1 (u)") {
		t.Fatalf("the member era must be an orphan:\n%s", out)
	}
	s.op("grant -as root -subject a -caps "+adminCaps+" -limit 2 -term 9d", "root-key", "a")
	s.block("dev block")
	s.op("adopt -as a -era root:2 -eras a:1", "a")
	s.op("adopt -as a -era root:2 -facts a:2.0,a:2.1", "a")
	s.block("dev block")
	l := s.ledger()
	for _, ref := range []string{"u:1.0", "u:1.1", "a:2.0", "a:2.1", "u:2.0"} {
		if !s.inForce(l, ref) {
			t.Fatalf("%s must be in force after the renewal", ref)
		}
	}
}

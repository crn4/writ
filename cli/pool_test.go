package cli

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/optext"
)

const poolCaps = adminCaps + ",pool:t1/*"

func TestPoolCaps(t *testing.T) {
	for _, tc := range []struct {
		in, shown string
	}{
		{"pool:t1/*", "pool:t1/*"},
		{"pool:t1|t2/*", "pool:t1|t2/*"},
		{"rule:t1,pool:t1/*", "rule:t1,pool:t1/*"},
	} {
		c, err := parseCaps(tc.in)
		if err != nil {
			t.Fatalf("%s: %v", tc.in, err)
		}
		if _, ok := c.Find(op.ActPool); !ok {
			t.Fatalf("%s: no pool capability", tc.in)
		}
		if got := optext.Caps(c); got != tc.shown {
			t.Fatalf("%s: shown as %q", tc.in, got)
		}
	}
	for _, in := range []string{"pool", "pool:", "pools:t1"} {
		if _, err := parseCaps(in); err == nil {
			t.Fatalf("%q accepted", in)
		}
	}
}

func TestPoolDraft(t *testing.T) {
	s := newShell(t, "a", "ci", "n1")
	s.grant("root", "", "a", poolCaps, 4, "6d")
	s.block("dev block")
	for _, tc := range []struct {
		cmd  string
		want []string
	}{
		{"pool add ci -as a -era root:1 -owner t1 -tags t1,t1/ci -members 3",
			[]string{"queued a:1", "pool by a in era root:1", "pool key ci for area t1, tags t1,t1/ci", "3 members",
				"pool a:1.0, tags a:1.1..2", "ci               missing"}},
		{"op pool -as a -era root:1 -key ci -owner t1/x",
			[]string{"pool key ci for area t1/x, tags none", "1 members", "pool a:1.0\n"}},
		{"op grant -as root -subject a -caps pool:t1 -limit 1 -term 1d", []string{"caps pool:t1"}},
	} {
		out, err := s.exec(tc.cmd)
		if err != nil {
			t.Fatalf("%s: %v", tc.cmd, err)
		}
		for _, w := range tc.want {
			if !strings.Contains(out, w) {
				t.Fatalf("%s: no %q in\n%s", tc.cmd, w, out)
			}
		}
		s.run("queue drop " + queued.FindStringSubmatch(out)[1] + " -later")
	}
	for _, cmd := range []string{
		"pool add ci -as a -era root:1 -owner t1 -members 0",
		"pool add ci -as a -era root:1 -owner t1 -members 4294967296",
		"pool add ci -as a -era root:1 -tags t1",
		"pool add nobody -as a -era root:1 -owner t1",
		"pool add -as a -era root:1 -owner t1",
		"pool add ci -as a -era root:1 -owner t1 extra",
		"pool retire",
		"pool retire n1 -as a -era root:1",
		"pool retire a:1.0 -as a -era root:1",
		"pool list x",
		"pool nope ci",
		"op retire -as a -era root:1",
		"op retire -as a -era root:1 -node a:1.0 -pool ci",
		"pool add ci -as a -era root:1 -owner t1 -key other",
		"pool retire ci -as a -era root:1 -pool=other",
		"pool retire ci -as a -era root:1 -node a:1.0",
	} {
		if _, err := s.exec(cmd); err == nil {
			t.Fatalf("%s: accepted", cmd)
		}
	}
	if out := s.run("queue"); strings.Contains(out, "pool") || strings.Contains(out, "retire") {
		t.Fatalf("a refused command was queued:\n%s", out)
	}
}

func (s *shell) do(cmd string, signers ...string) string {
	s.t.Helper()
	m := queued.FindStringSubmatch(s.run(cmd))
	if m == nil {
		s.t.Fatalf("%s: nothing queued", cmd)
	}
	for _, k := range signers {
		s.run("sign " + m[1] + " -key " + k)
	}
	return m[1]
}

func TestPoolLifecycle(t *testing.T) {
	s := newShell(t, "a", "u", "ci", "ci2", "ci3", "n1")
	s.grant("root", "", "a", poolCaps, 4, "6d")
	s.grant("root", "", "u", "rule:t1/*,enroll:t1/*", 4, "6d")
	s.block("dev block")
	s.do("pool add ci -as a -era root:1 -owner t1 -tags t1,t1/ci -members 3", "a", "ci")
	s.enroll("u", "root:2", "n1", "t1", "")
	s.block("dev block")
	l := s.ledger()
	if !s.inForce(l, "a:1.0") || !s.inForce(l, "a:1.1") || !s.inForce(l, "a:1.2") {
		t.Fatal("the pool and its tags must be in force")
	}
	pub, err := s.e.public("ci")
	if err != nil {
		t.Fatal(err)
	}
	id := pub.ID()
	want := "pool a:1.0 key ci id " + hex.EncodeToString(id[:]) + " area t1 tags t1,t1/ci members 3 in force\n"
	if out := s.run("pool list"); out != want {
		t.Fatalf("pool list:\n%s\nwant\n%s", out, want)
	}
	if out := s.run("dev show"); !strings.Contains(out, "pool a:1.0 key ci members 3 in force") {
		t.Fatalf("dev show has no pool:\n%s", out)
	}

	for _, cmd := range []string{
		"pool retire n1 -as a -era root:1",
		"pool retire u -as a -era root:1",
		"pool retire u:1.0 -as a -era root:1",
		"pool retire a:1.1 -as a -era root:1",
	} {
		if out, err := s.exec(cmd); err == nil || !strings.Contains(err.Error(), "is not a pool") {
			t.Fatalf("%s: %v\n%s", cmd, err, out)
		}
	}

	refused := func(cmd string, signers ...string) {
		t.Helper()
		ref := s.do(cmd, signers...)
		if out := s.run("dev block"); !strings.Contains(out, ref+" rejected") {
			t.Fatalf("%s must be rejected:\n%s", cmd, out)
		}
		s.run("queue drop " + ref + " -later")
	}
	refused("pool add ci2 -as u -era root:2 -owner t1 -members 1", "u", "ci2")
	refused("pool add ci2 -as a -era root:1 -owner t1 -members 2", "a", "ci2")
	refused("pool retire ci -as u -era root:2", "u")
	refused("op retire -as u -era root:2 -node a:1.0", "u")
	if l := s.ledger(); !s.inForce(l, "a:1.0") {
		t.Fatal("the pool must survive the refused operations")
	}

	s.do("pool add ci2 -as a -era root:1 -owner t1 -members 1", "a", "ci2")
	s.block("dev block")
	refused("pool add ci3 -as a -era root:1 -owner t1 -members 1", "a", "ci3")

	s.do("pool retire ci2 -as ci2", "ci2")
	s.do("pool retire a:1.0 -as a -era root:1", "a")
	s.block("dev block")
	l = s.ledger()
	for _, ref := range []string{"a:1.0", "a:1.1", "a:1.2", "a:2.0"} {
		if s.inForce(l, ref) {
			t.Fatalf("%s must be out of force after the retire", ref)
		}
	}
	if out := s.run("pool list"); strings.Count(out, "tags none") != 2 || strings.Count(out, " gone\n") != 2 {
		t.Fatalf("pool list after the retire:\n%s", out)
	}
	s.do("pool add ci3 -as a -era root:1 -owner t1 -members 4", "a", "ci3")
	s.block("dev block")
	if l := s.ledger(); !s.inForce(l, "a:4.0") {
		t.Fatal("the retired pools must free the era's limit")
	}
}

package cli

import (
	"errors"
	"io/fs"
	"strings"
	"testing"

	"github.com/crn4/writ/draft"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/optext"
)

func TestParseDurationAndTime(t *testing.T) {
	for in, want := range map[string]uint64{"30": 30, "30s": 30, "15m": 900, "2h": 7200, "3d": 259200} {
		if got, err := parseDuration(in); err != nil || got != want {
			t.Fatalf("%s: %d %v", in, got, err)
		}
	}
	for _, in := range []string{"", "d", "-1d", "1w", "1.5h", "99999999999d"} {
		if _, err := parseDuration(in); err == nil {
			t.Fatalf("%q accepted", in)
		}
	}
	if got, _ := parseTime("@42", 1000); got != 42 {
		t.Fatalf("absolute: %d", got)
	}
	if got, _ := parseTime("+1m", 1000); got != 1060 {
		t.Fatalf("relative: %d", got)
	}
}

func TestParseCaps(t *testing.T) {
	c, err := parseCaps("grant:t1/*|t2,enroll:t1,route-own")
	if err != nil {
		t.Fatal(err)
	}
	shown := optext.Caps(c)
	again, err := parseCaps(shown)
	if err != nil || string(again.Bytes()) != string(c.Bytes()) {
		t.Fatalf("shown caps %q do not parse back: %v", shown, err)
	}
	g, ok := c.Find(op.ActGrant)
	t1, _ := op.NewPath("t1")
	sub, _ := op.NewPath("t1", "x")
	t2, _ := op.NewPath("t2")
	t2x, _ := op.NewPath("t2", "x")
	if !ok || !g.Area.Covers(sub) || !g.Area.Covers(t2) || g.Area.Covers(t2x) {
		t.Fatal("grant area")
	}
	if e, ok := c.Find(op.ActEnroll); !ok || !e.Area.Covers(t1) || e.Area.Covers(sub) {
		t.Fatal("enroll area")
	}
	if r, ok := c.Find(op.ActRouteOwn); !ok || r.Area.Len() != 0 {
		t.Fatal("route-own")
	}
	for _, in := range []string{"fly:t1", "grant", "route-own:t1", "grant:", "grant:t1//x"} {
		if _, err := parseCaps(in); err == nil {
			t.Fatalf("%q accepted", in)
		}
	}
}

func TestParsePortsAndPrefixes(t *testing.T) {
	ps, err := parsePorts("tcp:22,udp:53-60,1")
	if err != nil || ps.Len() != 3 {
		t.Fatalf("%v", err)
	}
	for _, in := range []string{"tcp:0", "tcp:22-20", "tcp", "sctp:1", "1:5", "tcp:70000"} {
		if _, err := parsePorts(in); err == nil {
			t.Fatalf("%q accepted", in)
		}
	}
	if px, err := parsePrefixes("10.0.0.0/8,fd00::/8"); err != nil || px.Len() != 2 {
		t.Fatalf("prefixes: %v", err)
	}
	for _, in := range []string{"10.0.0.1/8", "10.0.0.0", "x/8"} {
		if _, err := parsePrefixes(in); err == nil {
			t.Fatalf("%q accepted", in)
		}
	}
}

func TestParseRefs(t *testing.T) {
	s := newShell(t, "a")
	if r, err := s.e.factRef("a:3.2"); err != nil || r.Counter != 3 || r.Index != 2 {
		t.Fatalf("fact ref: %+v %v", r, err)
	}
	if r, err := s.e.eraRef("root:7"); err != nil || !r.Author.IsRoot() || r.Counter != 7 {
		t.Fatalf("root era: %+v %v", r, err)
	}
	for _, in := range []string{"a", "a:0", "a:x", "a:1.x", "nobody:1", "A:1"} {
		if _, err := s.e.factRef(in); err == nil {
			t.Fatalf("%q accepted", in)
		}
	}
	if _, err := s.e.eraRef("a:1.0"); err == nil {
		t.Fatal("era reference with an index accepted")
	}
}

func TestCLIRefusals(t *testing.T) {
	s := newShell(t, "a", "b", "n1")
	s.grant("root", "", "a", adminCaps, 2, "6d")
	s.block("dev block")
	if _, err := s.exec("op adopt -as a -era root:1 -facts a:1.0"); err == nil || !strings.Contains(err.Error(), "not an orphan") {
		t.Fatalf("adopt of a non-orphan: %v", err)
	}
	if out := s.run("queue"); strings.Contains(out, "adopt") {
		t.Fatal("a refused adopt was queued")
	}
	ref := s.op("enroll -as a -era root:1 -node n1 -wg " + s.wgKey() + " -name n1 -area t1")
	if _, err := s.exec("sign " + ref + " -key b"); !errors.Is(err, draft.ErrNotSlot) {
		t.Fatalf("stranger signs: %v", err)
	}
	if _, err := s.exec("sign a:9 -key a"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("unknown draft: %v", err)
	}
	s.run("queue drop " + ref)
	if out := s.run("queue"); strings.Contains(out, ref) {
		t.Fatal("dropped draft still queued")
	}
	shown := strings.Fields(s.run("key show n1"))
	byPub := s.op("enroll -as a -era root:1 -node " + shown[1] + ":" + shown[2] + " -wg " + s.wgKey() + " -name n1 -area t1")
	s.run("sign " + byPub + " -key n1")
	s.run("queue drop " + byPub)
	for _, cmd := range []string{
		"op enroll -as a -era root:1 -node n1 -wg 00 -name n1 -area t1",
		"op enroll -as a -era root:1 -node n1 -wg " + s.wgKey() + " -name n1",
		"op enroll -as a -era root:1 -node ed25519:zz -wg " + s.wgKey() + " -name n1 -area t1",
		"op enroll -as a -era root:1 -node rsa:00 -wg " + s.wgKey() + " -name n1 -area t1",
		"op enroll -as a -era root:1 -node ed25519:00 -wg " + s.wgKey() + " -name n1 -area t1",
		"op grant -as a -era root:1 -subject b -caps grant:t1 -limit 1 -term 1d",
		"op nope",
		"key new Bad_Name",
		"key new root",
		"key new nul",
		"key new com1",
		"key new lpt9",
	} {
		if _, err := s.exec(cmd); err == nil {
			t.Fatalf("%s: accepted", cmd)
		}
	}
}

func TestPrintable(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"fold: limit exceeded", "fold: limit exceeded"},
		{"\x1b[2J\x1b]0;owned\x07gone", "?[2J?]0;owned?gone"},
		{"line\nbreak\ttab", "line?break?tab"},
		{"ключ отозван", "ключ отозван"},
		{"", ""},
	} {
		if got := printable(c.in); got != c.want {
			t.Errorf("%q: %q, want %q", c.in, got, c.want)
		}
	}
}

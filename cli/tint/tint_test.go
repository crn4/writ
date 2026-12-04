package tint

import "testing"

func TestChoose(t *testing.T) {
	for _, c := range []struct {
		name     string
		mode     string
		terminal bool
		env      map[string]string
		want     Depth
		err      bool
	}{
		{"auto in a 256-colour terminal", "auto", true, map[string]string{"TERM": "xterm-256color"}, Colors256, false},
		{"an empty mode", "", true, map[string]string{"TERM": "xterm"}, Off, true},
		{"auto with truecolor", "auto", true, map[string]string{"TERM": "xterm-256color", "COLORTERM": "truecolor"}, TrueColor, false},
		{"auto with 24bit", "auto", true, map[string]string{"TERM": "xterm", "COLORTERM": "24BIT"}, TrueColor, false},
		{"auto in a plain terminal", "auto", true, map[string]string{"TERM": "xterm"}, Basic, false},
		{"auto into a pipe", "auto", false, map[string]string{"TERM": "xterm-256color"}, Off, false},
		{"auto with NO_COLOR", "auto", true, map[string]string{"TERM": "xterm-256color", "NO_COLOR": "1"}, Off, false},
		{"auto with an empty NO_COLOR", "auto", true, map[string]string{"TERM": "xterm", "NO_COLOR": ""}, Basic, false},
		{"auto in a dumb terminal", "auto", true, map[string]string{"TERM": "dumb"}, Off, false},
		{"auto without TERM", "auto", true, nil, Off, false},
		{"always into a pipe with NO_COLOR", "always", false, map[string]string{"NO_COLOR": "1"}, Basic, false},
		{"always with truecolor", "always", false, map[string]string{"COLORTERM": "truecolor"}, TrueColor, false},
		{"never in a truecolor terminal", "never", true, map[string]string{"TERM": "xterm-256color", "COLORTERM": "truecolor"}, Off, false},
		{"an unknown mode", "sometimes", true, nil, Off, true},
	} {
		got, err := Choose(c.mode, c.terminal, func(k string) string { return c.env[k] })
		if got != c.want || (err != nil) != c.err {
			t.Errorf("%s: %v %v, want %v (error %v)", c.name, got, err, c.want, c.err)
		}
	}
}

func TestPaint(t *testing.T) {
	for _, c := range []struct {
		depth Depth
		role  Role
		in    string
		want  string
	}{
		{Off, Good, "in force", "in force"},
		{Basic, Good, "in force", "\x1b[32min force\x1b[0m"},
		{Basic, Bad, "revoked", "\x1b[31mrevoked\x1b[0m"},
		{Colors256, Warn, "orphan", "\x1b[38;5;172morphan\x1b[0m"},
		{Basic, Muted, "gone", "\x1b[2mgone\x1b[0m"},
		{TrueColor, Muted, "gone", "\x1b[38;2;138;147;166mgone\x1b[0m"},
		{TrueColor, Good, "", ""},
		{TrueColor, roles, "x", "x"},
	} {
		if got := New(c.depth).Paint(c.role, c.in); got != c.want {
			t.Errorf("%v %v %q: %q, want %q", c.depth, c.role, c.in, got, c.want)
		}
	}
}

var sink string

func BenchmarkPaint(b *testing.B) {
	p := New(TrueColor)
	b.ReportAllocs()
	for b.Loop() {
		sink = p.Paint(Good, "in force")
	}
}

package main

import (
	"slices"
	"testing"
)

func TestColorMode(t *testing.T) {
	for _, c := range []struct {
		name string
		args []string
		mode string
		rest []string
	}{
		{"none", []string{"queue"}, "auto", []string{"queue"}},
		{"equals", []string{"--color=never", "queue"}, "never", []string{"queue"}},
		{"separate", []string{"--color", "always", "dev", "show"}, "always", []string{"dev", "show"}},
		{"only the first argument", []string{"queue", "--color=never"}, "auto", []string{"queue", "--color=never"}},
		{"a bare flag", []string{"--color"}, "auto", []string{"--color"}},
		{"one dash", []string{"-color=never", "queue"}, "never", []string{"queue"}},
		{"one dash, separate", []string{"-color", "always", "queue"}, "always", []string{"queue"}},
		{"an empty mode is passed on", []string{"--color=", "queue"}, "", []string{"queue"}},
		{"not a flag", []string{"color=never", "queue"}, "auto", []string{"color=never", "queue"}},
		{"three dashes", []string{"---color=never", "queue"}, "auto", []string{"---color=never", "queue"}},
		{"nothing", nil, "auto", nil},
	} {
		mode, rest := colorMode(c.args)
		if mode != c.mode || !slices.Equal(rest, c.rest) {
			t.Errorf("%s: %q %q, want %q %q", c.name, mode, rest, c.mode, c.rest)
		}
	}
}

func TestShownError(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"invite: rejected: plain", "invite: rejected: plain"},
		{"two\nlines\twith a tab", "two\nlines\twith a tab"},
		{"anchor said \x1b[2J\x1b]0;title\x07 done", "anchor said ?[2J?]0;title? done"},
		{"carriage\rreturn and \x00 nul and \x7f del", "carriage?return and ? nul and ? del"},
		{"c1 \u009b31m and bidi \u202eevil", "c1 ?31m and bidi ?evil"},
		{"unicode пароль ✓", "unicode пароль ✓"},
		{"raw c1 \x9b31m byte", "raw c1 \ufffd31m byte"},
		{"line\u2028separator", "line?separator"},
	} {
		if got := shown(c.in); got != c.want {
			t.Errorf("%q: %q, want %q", c.in, got, c.want)
		}
	}
}

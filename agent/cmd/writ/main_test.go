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

package tint

import (
	"errors"
	"strconv"
	"strings"
)

type Depth uint8

const (
	Off Depth = iota
	Basic
	Colors256
	TrueColor
)

type Role uint8

const (
	Good Role = iota
	Warn
	Bad
	Muted
	roles
)

var ErrMode = errors.New("color: the mode must be auto, always or never")

type rgb struct{ r, g, b uint8 }

var (
	palette = [roles]rgb{Good: {0x3f, 0xb5, 0x6f}, Warn: {0xe3, 0x9b, 0x22}, Bad: {0xe5, 0x53, 0x4b}, Muted: {0x8a, 0x93, 0xa6}}
	index   = [roles]uint8{Good: 71, Warn: 172, Bad: 167, Muted: 246}
	basic   = [roles]uint8{Good: 32, Warn: 33, Bad: 31, Muted: 2}
)

type Painter struct {
	depth Depth
	start [roles]string
}

func New(d Depth) Painter {
	p := Painter{depth: d}
	for r := range roles {
		switch d {
		case TrueColor:
			c := palette[r]
			p.start[r] = "\x1b[38;2;" + strconv.Itoa(int(c.r)) + ";" + strconv.Itoa(int(c.g)) + ";" + strconv.Itoa(int(c.b)) + "m"
		case Colors256:
			p.start[r] = "\x1b[38;5;" + strconv.Itoa(int(index[r])) + "m"
		case Basic:
			p.start[r] = "\x1b[" + strconv.Itoa(int(basic[r])) + "m"
		}
	}
	return p
}

func (p Painter) On() bool { return p.depth != Off }

func (p Painter) Paint(r Role, s string) string {
	if p.depth == Off || r >= roles || s == "" {
		return s
	}
	return p.start[r] + s + "\x1b[0m"
}

func Choose(mode string, terminal bool, env func(string) string) (Depth, error) {
	switch mode {
	case "never":
		return Off, nil
	case "auto":
		if !terminal || env("NO_COLOR") != "" || env("TERM") == "dumb" || env("TERM") == "" {
			return Off, nil
		}
	case "always":
	default:
		return Off, ErrMode
	}
	switch ct := strings.ToLower(env("COLORTERM")); {
	case ct == "truecolor" || ct == "24bit":
		return TrueColor, nil
	case strings.Contains(env("TERM"), "256color"):
		return Colors256, nil
	}
	return Basic, nil
}

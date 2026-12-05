package main

import (
	"strings"
	"unicode/utf8"
)

func modifiedUTF8(s string) string {
	return strings.Map(func(r rune) rune {
		if r == 0 || r > 0xffff || r == utf8.RuneError {
			return '?'
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
}

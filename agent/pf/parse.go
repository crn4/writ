package pf

import (
	"bufio"
	"strings"
)

const hook = `"com.apple/*" all`

func Enabled(info string) bool {
	sc := bufio.NewScanner(strings.NewReader(info))
	for sc.Scan() {
		if f := strings.Fields(sc.Text()); len(f) >= 2 && f[0] == "Status:" {
			return f[1] == "Enabled"
		}
	}
	return false
}

func RdrHooked(nat string) bool {
	sc := bufio.NewScanner(strings.NewReader(nat))
	for sc.Scan() {
		if strings.TrimSpace(sc.Text()) == "rdr-anchor "+hook {
			return true
		}
	}
	return false
}

func FilterHooked(rules string) bool {
	sc := bufio.NewScanner(strings.NewReader(rules))
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l == "" || strings.HasPrefix(l, "scrub") {
			continue
		}
		return l == "anchor "+hook
	}
	return false
}

func Token(out string) (string, bool) {
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 3 && f[0] == "Token" && f[1] == ":" && f[2] != "" && strings.Trim(f[2], "0123456789") == "" {
			return f[2], true
		}
	}
	return "", false
}

func Referenced(refs, token string) bool {
	sc := bufio.NewScanner(strings.NewReader(refs))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 3 {
			continue
		}
		for _, x := range f[1:] {
			if x == token {
				return true
			}
		}
	}
	return false
}

func Killing(loaded string) bool {
	sc := bufio.NewScanner(strings.NewReader(loaded))
	for sc.Scan() {
		if strings.TrimSpace(sc.Text()) == "block drop out quick all" {
			return true
		}
	}
	return false
}

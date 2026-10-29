//go:build !darwin

package run

func primaries() (v4, v6 int, ok bool) { return 0, 0, false }

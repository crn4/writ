//go:build !unix

package privsep

func seal() error { return nil }

//go:build !darwin

package bound

const Needed = false

func set(int, bool, int) error { return nil }

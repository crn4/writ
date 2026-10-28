//go:build !unix

package forwarding

type Installed struct{}

func (*Installed) Remove() error { return nil }

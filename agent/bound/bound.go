package bound

import (
	"strings"
	"sync/atomic"
	"syscall"
)

type Interfaces struct {
	v4, v6 atomic.Int32
}

func (b *Interfaces) Set(v4, v6 int) {
	b.v4.Store(int32(v4))
	b.v6.Store(int32(v6))
}

func (b *Interfaces) Index(v6 bool) int {
	if v6 {
		return int(b.v6.Load())
	}
	return int(b.v4.Load())
}

func (b *Interfaces) Control(network, _ string, c syscall.RawConn) error {
	v6 := strings.HasSuffix(network, "6")
	return To(c, v6, b.Index(v6))
}

func To(c syscall.RawConn, v6 bool, index int) error {
	var err error
	if cerr := c.Control(func(fd uintptr) { err = set(int(fd), v6, index) }); cerr != nil {
		return cerr
	}
	return err
}

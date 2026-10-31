package bound

import (
	"context"
	"errors"
	"hash/maphash"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/conn"
)

const ways = 4

type ways4 struct {
	slot [ways]atomic.Pointer[conn.StdNetEndpoint]
	next atomic.Uint32
}

type sockets struct {
	v4, v6 *net.UDPConn
}

type Bind struct {
	ifc    *Interfaces
	buffer int
	mu     sync.Mutex
	open   atomic.Pointer[sockets]
	seed   maphash.Seed
	seen   []ways4
}

func NewBind(ifc *Interfaces, buffer, cache int) *Bind {
	return &Bind{ifc: ifc, buffer: buffer, seed: maphash.MakeSeed(), seen: make([]ways4, max(1, cache/ways))}
}

func (b *Bind) Interfaces() *Interfaces { return b.ifc }

func (b *Bind) control(network, address string, c syscall.RawConn) error {
	if err := c.Control(func(fd uintptr) {
		unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, b.buffer)
		unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUF, b.buffer)
	}); err != nil {
		return err
	}
	return b.ifc.Control(network, address, c)
}

func (b *Bind) listen(network string, port int) (*net.UDPConn, int, error) {
	lc := net.ListenConfig{Control: b.control}
	pc, err := lc.ListenPacket(context.Background(), network, net.JoinHostPort("", strconv.Itoa(port)))
	if err != nil {
		return nil, 0, err
	}
	c := pc.(*net.UDPConn)
	return c, c.LocalAddr().(*net.UDPAddr).Port, nil
}

func (b *Bind) Open(uport uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.open.Load() != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	for tries := 0; ; tries++ {
		v4, port, err := b.listen("udp4", int(uport))
		if err != nil && !errors.Is(err, syscall.EAFNOSUPPORT) {
			return nil, 0, err
		}
		v6, port6, err := b.listen("udp6", port)
		if uport == 0 && errors.Is(err, syscall.EADDRINUSE) && tries < 100 {
			v4.Close()
			continue
		}
		if err != nil && !errors.Is(err, syscall.EAFNOSUPPORT) {
			if v4 != nil {
				v4.Close()
			}
			return nil, 0, err
		}
		s := &sockets{v4: v4, v6: v6}
		var fns []conn.ReceiveFunc
		if v4 != nil {
			fns = append(fns, b.receive(v4))
		}
		if v6 != nil {
			port = port6
			fns = append(fns, b.receive(v6))
		}
		if len(fns) == 0 {
			return nil, 0, syscall.EAFNOSUPPORT
		}
		b.open.Store(s)
		return fns, uint16(port), nil
	}
}

func (b *Bind) endpoint(a netip.AddrPort) *conn.StdNetEndpoint {
	s := &b.seen[maphash.Comparable(b.seed, a)%uint64(len(b.seen))]
	free := -1
	for i := range s.slot {
		e := s.slot[i].Load()
		if e == nil {
			if free < 0 {
				free = i
			}
			continue
		}
		if e.AddrPort == a {
			return e
		}
	}
	if free < 0 {
		free = int(s.next.Add(1) % ways)
	}
	e := &conn.StdNetEndpoint{AddrPort: a}
	s.slot[free].Store(e)
	return e
}

func (b *Bind) receive(c *net.UDPConn) conn.ReceiveFunc {
	return func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n, from, err := c.ReadFromUDPAddrPort(bufs[0])
		if err != nil {
			return 0, err
		}
		sizes[0], eps[0] = n, b.endpoint(from)
		return 1, nil
	}
}

func (b *Bind) Rebind() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.open.Load()
	if s == nil {
		return nil
	}
	var errs []error
	for _, c := range []struct {
		c  *net.UDPConn
		v6 bool
	}{{s.v4, false}, {s.v6, true}} {
		if c.c == nil {
			continue
		}
		rc, err := c.c.SyscallConn()
		if err == nil {
			err = To(rc, c.v6, b.ifc.Index(c.v6))
		}
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func (b *Bind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.open.Swap(nil)
	if s == nil {
		return nil
	}
	var errs []error
	for _, c := range []*net.UDPConn{s.v4, s.v6} {
		if c != nil {
			errs = append(errs, c.Close())
		}
	}
	return errors.Join(errs...)
}

func (b *Bind) SetMark(uint32) error { return nil }

func (b *Bind) BatchSize() int { return 1 }

func (b *Bind) ParseEndpoint(s string) (conn.Endpoint, error) {
	a, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return &conn.StdNetEndpoint{AddrPort: a}, nil
}

func (b *Bind) Send(bufs [][]byte, ep conn.Endpoint) error {
	e, ok := ep.(*conn.StdNetEndpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	s := b.open.Load()
	if s == nil {
		return net.ErrClosed
	}
	to, c := e.AddrPort, s.v6
	if to.Addr().Is4() || to.Addr().Is4In6() {
		to, c = netip.AddrPortFrom(to.Addr().Unmap(), to.Port()), s.v4
	}
	if c == nil {
		return syscall.EAFNOSUPPORT
	}
	for _, buf := range bufs {
		if _, err := c.WriteToUDPAddrPort(buf, to); err != nil {
			return err
		}
	}
	return nil
}

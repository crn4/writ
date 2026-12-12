package dnsd

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/crn4/writ/dns"
)

type Upstream struct {
	Resolvers []netip.Addr
	V4, V6    netip.Addr
	Port      uint16
	Network   []netip.Prefix
	Timeout   time.Duration
	Control   func(network, address string, c syscall.RawConn) error
	Local     func(netip.Addr) bool
}

func (u *Upstream) allowed(a netip.Addr) bool {
	a = a.Unmap()
	if a == u.V4 || a == u.V6 {
		return true
	}
	if u.Local != nil && !u.Local(a) {
		return false
	}
	return !slices.ContainsFunc(u.Network, func(p netip.Prefix) bool { return p.Contains(a) })
}

func (u *Upstream) source(r netip.Addr) netip.Addr {
	if r.Is4() {
		return u.V4
	}
	return u.V6
}

var buffers = sync.Pool{New: func() any { return new([65535]byte) }}

func (u *Upstream) exchange(ctx context.Context, q []byte, stream bool, current func() bool) []byte {
	for _, r := range u.Resolvers {
		if ctx.Err() != nil || !current() {
			return nil
		}
		src := u.source(r)
		if !src.IsValid() {
			continue
		}
		reply := u.ask(ctx, q, src, r, stream)
		if reply == nil {
			continue
		}
		if dns.Unsafe(reply, u.inside) || !current() {
			return nil
		}
		return reply
	}
	return nil
}

func (u *Upstream) inside(a netip.Addr) bool {
	return slices.ContainsFunc(u.Network, func(p netip.Prefix) bool { return p.Contains(a) })
}

func (u *Upstream) ask(ctx context.Context, q []byte, src, dst netip.Addr, stream bool) []byte {
	var id [2]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil
	}
	out := append([]byte(nil), q...)
	copy(out, id[:])
	d := net.Dialer{Timeout: u.Timeout, Control: u.Control}
	network := "udp"
	if stream {
		network = "tcp"
		d.LocalAddr = net.TCPAddrFromAddrPort(netip.AddrPortFrom(src, 0))
	} else {
		d.LocalAddr = net.UDPAddrFromAddrPort(netip.AddrPortFrom(src, 0))
	}
	c, err := d.DialContext(ctx, network, netip.AddrPortFrom(dst, u.Port).String())
	if err != nil {
		return nil
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	c.SetDeadline(time.Now().Add(u.Timeout))
	var reply []byte
	if stream {
		reply = streamed(c, out)
	} else {
		reply = datagram(c, out, id)
	}
	if len(reply) < 12 || reply[0] != id[0] || reply[1] != id[1] || reply[2]&0x80 == 0 || !dns.SameQuestion(q, reply) {
		return nil
	}
	copy(reply, q[:2])
	return reply
}

func datagram(c net.Conn, q []byte, id [2]byte) []byte {
	if _, err := c.Write(q); err != nil {
		return nil
	}
	buf := buffers.Get().(*[65535]byte)
	defer buffers.Put(buf)
	for {
		n, err := c.Read(buf[:])
		if err != nil {
			return nil
		}
		if n >= 2 && buf[0] == id[0] && buf[1] == id[1] {
			return append([]byte(nil), buf[:n]...)
		}
	}
}

func streamed(c net.Conn, q []byte) []byte {
	msg := binary.BigEndian.AppendUint16(nil, uint16(len(q)))
	if _, err := c.Write(append(msg, q...)); err != nil {
		return nil
	}
	var l [2]byte
	if _, err := io.ReadFull(c, l[:]); err != nil {
		return nil
	}
	buf := make([]byte, binary.BigEndian.Uint16(l[:]))
	if _, err := io.ReadFull(c, buf); err != nil {
		return nil
	}
	return buf
}

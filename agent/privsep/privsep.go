package privsep

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/crn4/writ/params"
	"golang.org/x/sys/unix"
)

const (
	cmdAddress  = 1
	cmdDNS      = 2
	cmdResolver = 3
	cmdBound    = 4
	replyOK     = 0
	replyErr    = 1
	headLen     = 2
	maxRequest  = headLen + 16
	maxReply    = 256
	maxFiles    = 4
	maxControl  = 4096
)

var (
	ErrRequest = errors.New("privsep: malformed request")
	ErrRange   = errors.New("privsep: address outside the network")
	ErrChanged = errors.New("privsep: the node's address cannot change")
	ErrRefused = errors.New("privsep: the parent refused")
	ErrRoot    = errors.New("privsep: the child must not run as root")
	ErrNothing = errors.New("privsep: no address left to serve DNS on")
	ErrFiles   = errors.New("privsep: unexpected descriptors")
	ErrOps     = errors.New("privsep: the parent needs Add, a period for Refresh and a loopback address for loopback DNS")
)

type Ops struct {
	Add       func(ifname string, p netip.Prefix) error
	Listen    func(a netip.Addr) (udp, tcp *os.File, err error)
	Loopback  netip.Addr
	Integrate func(served []netip.Addr) error
	Refresh   func() error
	Every     time.Duration
	Pinned    func(a netip.Addr)
	Reload    func()
	Tick      func()
	Bound     func(on bool, epoch byte) error
	Child     func()
}

var carrierGrade = netip.MustParsePrefix("100.64.0.0/10")

type Parent struct {
	ifname       string
	prefix       params.ULA
	ops          Ops
	v6, v4       netip.Addr
	done6, done4 bool
	dns6, dns4   bool
	dnsLoopback  bool
	served       []netip.Addr
	integrated   bool
	kicked       atomic.Bool
	nudged       atomic.Bool
	conn         atomic.Pointer[net.UnixConn]
}

func NewParent(ifname string, prefix params.ULA, ops Ops) (*Parent, error) {
	if ops.Add == nil || (ops.Refresh != nil || ops.Tick != nil) && ops.Every <= 0 {
		return nil, ErrOps
	}
	if ops.Loopback.IsValid() && (ops.Loopback.Is4In6() || !ops.Loopback.IsLoopback()) {
		return nil, ErrOps
	}
	return &Parent{ifname: ifname, prefix: prefix, ops: ops}, nil
}

func (p *Parent) handle(req []byte) ([]*os.File, []byte, func(), error) {
	switch {
	case len(req) == 1 && req[0] == cmdDNS:
		files, err := p.dns()
		if err != nil || p.ops.Integrate == nil {
			return files, nil, nil, err
		}
		return files, nil, p.integrate, nil
	case len(req) == 1 && req[0] == cmdResolver:
		integrated := byte(0)
		if p.integrated {
			integrated = 1
		}
		return nil, []byte{integrated}, nil, nil
	case len(req) == 3 && req[0] == cmdBound && req[1] <= 1:
		if p.ops.Bound == nil {
			return nil, nil, nil, ErrRefused
		}
		return nil, nil, nil, p.ops.Bound(req[1] == 1, req[2])
	}
	return nil, nil, nil, p.address(req)
}

func (p *Parent) integrate() {
	p.integrated = p.ops.Integrate(p.served) == nil
}

func (p *Parent) refresh() {
	if len(p.served) > 0 && p.ops.Integrate != nil {
		p.integrated = p.ops.Refresh() == nil
	}
}

func (p *Parent) dns() ([]*os.File, error) {
	if p.ops.Listen == nil {
		return nil, ErrNothing
	}
	type target struct {
		done bool
		addr netip.Addr
		dns  *bool
	}
	targets := []target{{p.done6, p.v6, &p.dns6}, {p.done4, p.v4, &p.dns4}}
	if p.ops.Loopback.IsValid() {
		targets = []target{{true, p.ops.Loopback, &p.dnsLoopback}}
	}
	var files []*os.File
	var failed error
	for _, f := range targets {
		if !f.done || *f.dns {
			continue
		}
		u, t, err := p.ops.Listen(f.addr)
		if err != nil {
			failed = err
			continue
		}
		*f.dns = true
		p.served = append(p.served, f.addr)
		files = append(files, u, t)
	}
	if len(files) == 0 && failed != nil {
		return nil, failed
	}
	if len(files) == 0 {
		return nil, ErrNothing
	}
	return files, nil
}

func (p *Parent) address(req []byte) error {
	if len(req) < 1 || req[0] != cmdAddress {
		return ErrRequest
	}
	a, ok := netip.AddrFromSlice(req[1:])
	if !ok || a.Is4In6() {
		return ErrRequest
	}
	var have *netip.Addr
	var done *bool
	var pfx netip.Prefix
	if a.Is6() {
		b := a.As16()
		if [6]byte(b[:6]) != [6]byte(p.prefix) {
			return ErrRange
		}
		have, done, pfx = &p.v6, &p.done6, netip.PrefixFrom(a, 48)
	} else {
		if !carrierGrade.Contains(a) {
			return ErrRange
		}
		have, done, pfx = &p.v4, &p.done4, netip.PrefixFrom(a, carrierGrade.Bits())
	}
	if have.IsValid() && *have != a {
		return ErrChanged
	}
	*have = a
	if *done {
		return nil
	}
	if err := p.ops.Add(p.ifname, pfx); err != nil {
		return err
	}
	*done = true
	if p.ops.Pinned != nil {
		p.ops.Pinned(a)
	}
	return nil
}

func (p *Parent) Kick() {
	p.kicked.Store(true)
	if c := p.conn.Load(); c != nil {
		c.SetReadDeadline(time.Now())
	}
}

func (p *Parent) Nudge() {
	p.nudged.Store(true)
	if c := p.conn.Load(); c != nil {
		c.SetReadDeadline(time.Now())
	}
}

func (p *Parent) reload() {
	if p.kicked.Swap(false) && p.ops.Reload != nil {
		p.ops.Reload()
	}
}

func (p *Parent) Serve(c *net.UnixConn) error {
	buf := make([]byte, maxRequest+1)
	oob := make([]byte, maxControl)
	p.conn.Store(c)
	defer p.conn.Store(nil)
	if p.ops.Child != nil {
		p.ops.Child()
	}
	periodic := p.ops.Refresh != nil || p.ops.Tick != nil
	next := time.Now().Add(p.ops.Every)
	for {
		p.reload()
		if p.nudged.Swap(false) && p.ops.Tick != nil {
			p.ops.Tick()
		}
		if periodic && !time.Now().Before(next) {
			next = time.Now().Add(p.ops.Every)
			p.refresh()
			if p.ops.Tick != nil {
				p.ops.Tick()
			}
		}
		if periodic {
			c.SetReadDeadline(next)
		} else {
			c.SetReadDeadline(time.Time{})
		}
		if p.kicked.Load() || p.nudged.Load() {
			continue
		}
		n, oobn, flags, _, err := c.ReadMsgUnix(buf, oob)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			continue
		}
		if err != nil {
			return err
		}
		var files []*os.File
		var after func()
		tag := byte(0)
		if n >= headLen {
			tag = buf[1]
		}
		reply := []byte{replyOK, tag}
		switch {
		case oobn > 0 || flags&unix.MSG_CTRUNC != 0:
			closeRights(oob[:oobn])
			reply = append([]byte{replyErr, tag}, ErrFiles.Error()...)
		case n < headLen || n > maxRequest:
			reply = append([]byte{replyErr, tag}, ErrRequest.Error()...)
		default:
			var payload []byte
			req := append([]byte{buf[0]}, buf[headLen:n]...)
			if files, payload, after, err = p.handle(req); err != nil {
				reply = append([]byte{replyErr, tag}, err.Error()...)
			} else {
				reply = append(reply, payload...)
			}
		}
		fds := make([]int, len(files))
		for i, f := range files {
			fds[i] = int(f.Fd())
		}
		var rights []byte
		if len(fds) > 0 {
			rights = unix.UnixRights(fds...)
		}
		_, _, err = c.WriteMsgUnix(reply, rights, nil)
		for _, f := range files {
			f.Close()
		}
		if err != nil {
			return err
		}
		if after != nil {
			after()
		}
	}
}

func closeRights(oob []byte) {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return
	}
	for i := range msgs {
		if fds, err := unix.ParseUnixRights(&msgs[i]); err == nil {
			closeAll(fds)
		}
	}
}

type Client struct {
	mu      sync.Mutex
	c       *net.UnixConn
	timeout time.Duration
	tag     byte
}

func NewClient(f *os.File, timeout time.Duration) (*Client, error) {
	fc, err := net.FileConn(f)
	if err != nil {
		return nil, err
	}
	c, ok := fc.(*net.UnixConn)
	if !ok {
		fc.Close()
		return nil, ErrRequest
	}
	return &Client{c: c, timeout: timeout}, nil
}

func (c *Client) call(cmd byte, args []byte) ([]int, []byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.tag++
	tag := c.tag
	c.c.SetDeadline(time.Now().Add(c.timeout))
	if _, err := c.c.Write(append([]byte{cmd, tag}, args...)); err != nil {
		return nil, nil, err
	}
	buf := make([]byte, maxReply)
	oob := make([]byte, maxControl)
	for {
		n, oobn, flags, _, err := c.c.ReadMsgUnix(buf, oob)
		if err != nil {
			return nil, nil, err
		}
		var fds []int
		msgs, perr := unix.ParseSocketControlMessage(oob[:oobn])
		for i := range msgs {
			if got, err := unix.ParseUnixRights(&msgs[i]); err == nil {
				fds = append(fds, got...)
			}
		}
		if perr != nil || flags&unix.MSG_CTRUNC != 0 {
			closeAll(fds)
			return nil, nil, ErrFiles
		}
		if n < headLen || buf[1] != tag {
			closeAll(fds)
			continue
		}
		if buf[0] != replyOK {
			closeAll(fds)
			return nil, nil, errors.Join(ErrRefused, errors.New(string(buf[headLen:n])))
		}
		return fds, buf[headLen:n], nil
	}
}

func closeAll(fds []int) {
	for _, fd := range fds {
		unix.Close(fd)
	}
}

func (c *Client) Address(a netip.Addr) error {
	fds, payload, err := c.call(cmdAddress, a.AsSlice())
	if err == nil && (len(fds) > 0 || len(payload) > 0) {
		closeAll(fds)
		return ErrFiles
	}
	return err
}

func (c *Client) DNS() ([]*os.File, error) {
	fds, payload, err := c.call(cmdDNS, nil)
	if err != nil {
		return nil, err
	}
	if len(fds) == 0 || len(fds)%2 != 0 || len(fds) > maxFiles || len(payload) != 0 {
		closeAll(fds)
		return nil, ErrFiles
	}
	files := make([]*os.File, len(fds))
	for i, fd := range fds {
		unix.CloseOnExec(fd)
		files[i] = os.NewFile(uintptr(fd), "dns")
	}
	return files, nil
}

func (c *Client) Resolver() (bool, error) {
	fds, payload, err := c.call(cmdResolver, nil)
	if err != nil {
		return false, err
	}
	if len(fds) > 0 || len(payload) != 1 || payload[0] > 1 {
		closeAll(fds)
		return false, ErrFiles
	}
	return payload[0] == 1, nil
}

func (c *Client) Bound(on bool, epoch byte) error {
	arg := byte(0)
	if on {
		arg = 1
	}
	fds, payload, err := c.call(cmdBound, []byte{arg, epoch})
	if err == nil && (len(fds) > 0 || len(payload) > 0) {
		closeAll(fds)
		return ErrFiles
	}
	return err
}

func (c *Client) Close() error { return c.c.Close() }

package privsep

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/crn4/writ/params"
)

const (
	cmdAddress = 1
	replyOK    = 0
	replyErr   = 1
	maxRequest = 1 + 16
)

var (
	ErrRequest = errors.New("privsep: malformed request")
	ErrRange   = errors.New("privsep: address outside the network")
	ErrChanged = errors.New("privsep: the node's address cannot change")
	ErrRefused = errors.New("privsep: the parent refused")
	ErrRoot    = errors.New("privsep: the child must not run as root")
)

var carrierGrade = netip.MustParsePrefix("100.64.0.0/10")

type Parent struct {
	ifname       string
	prefix       params.ULA
	add          func(ifname string, p netip.Prefix) error
	v6, v4       netip.Addr
	done6, done4 bool
}

func NewParent(ifname string, prefix params.ULA, add func(string, netip.Prefix) error) *Parent {
	return &Parent{ifname: ifname, prefix: prefix, add: add}
}

func (p *Parent) handle(req []byte) error {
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
	if err := p.add(p.ifname, pfx); err != nil {
		return err
	}
	*done = true
	return nil
}

func (p *Parent) Serve(c *net.UnixConn) error {
	buf := make([]byte, maxRequest+1)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return err
		}
		reply := []byte{replyOK}
		if n == 0 || n > maxRequest {
			reply = append([]byte{replyErr}, ErrRequest.Error()...)
		} else if err := p.handle(buf[:n]); err != nil {
			reply = append([]byte{replyErr}, err.Error()...)
		}
		if _, err := c.Write(reply); err != nil {
			return err
		}
	}
}

type Client struct {
	c       *net.UnixConn
	timeout time.Duration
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

func (c *Client) Address(a netip.Addr) error {
	req := append([]byte{cmdAddress}, a.AsSlice()...)
	c.c.SetDeadline(time.Now().Add(c.timeout))
	if _, err := c.c.Write(req); err != nil {
		return err
	}
	buf := make([]byte, 256)
	n, err := c.c.Read(buf)
	if err != nil {
		return err
	}
	if n < 1 || buf[0] != replyOK {
		return errors.Join(ErrRefused, errors.New(string(buf[min(n, 1):n])))
	}
	return nil
}

func (c *Client) Close() error { return c.c.Close() }

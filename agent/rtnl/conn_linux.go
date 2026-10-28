package rtnl

import (
	"errors"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

var ErrTimeout = errors.New("rtnl: no answer from the kernel in time")

type Conn struct {
	fd      int
	timeout time.Duration
	seq     uint32
	buf     []byte
}

func Dial(timeout time.Duration) (*Conn, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		unix.Close(fd)
		return nil, err
	}
	unix.SetsockoptInt(fd, unix.SOL_NETLINK, unix.NETLINK_GET_STRICT_CHK, 1)
	return &Conn{fd: fd, timeout: timeout, seq: uint32(time.Now().UnixNano()), buf: make([]byte, 1<<16)}, nil
}

func (c *Conn) Close() error { return unix.Close(c.fd) }

func (c *Conn) Next() uint32 {
	c.seq++
	return c.seq
}

func (c *Conn) send(b []byte) error {
	for {
		err := unix.Sendto(c.fd, b, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK})
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}

func (c *Conn) recv(deadline time.Time) ([]Message, error) {
	for {
		left := time.Until(deadline)
		if left <= 0 {
			return nil, ErrTimeout
		}
		tv := unix.NsecToTimeval(left.Nanoseconds())
		if err := unix.SetsockoptTimeval(c.fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
			return nil, err
		}
		n, _, err := unix.Recvfrom(c.fd, c.buf, 0)
		if errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN) {
			continue
		}
		if err != nil {
			return nil, err
		}
		return Split(c.buf[:n])
	}
}

func (c *Conn) Do(b []byte, seq uint32) error {
	if err := c.send(b); err != nil {
		return err
	}
	deadline := time.Now().Add(c.timeout)
	for {
		msgs, err := c.recv(deadline)
		if err != nil {
			return err
		}
		for i := range msgs {
			if msgs[i].Seq != seq {
				continue
			}
			code, ok := Errno(&msgs[i])
			if !ok {
				return ErrReply
			}
			if code != 0 {
				return syscall.Errno(code)
			}
			return nil
		}
	}
}

func (c *Conn) Dump(b []byte, seq uint32) ([]Message, error) {
	if err := c.send(b); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(c.timeout)
	var out []Message
	intr := false
	for {
		msgs, err := c.recv(deadline)
		if err != nil {
			return nil, err
		}
		for i := range msgs {
			m := msgs[i]
			if m.Seq != seq {
				continue
			}
			intr = intr || Interrupted(&m)
			if IsDone(&m) {
				if intr {
					return nil, ErrInterrupted
				}
				return out, nil
			}
			if code, ok := Errno(&m); ok {
				if code != 0 {
					return nil, syscall.Errno(code)
				}
				continue
			}
			m.Body = append([]byte(nil), m.Body...)
			out = append(out, m)
		}
	}
}

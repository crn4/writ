package nft

import (
	"encoding/binary"
	"errors"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

var ErrReply = errors.New("nft: malformed netlink reply")

type Conn struct {
	fd      int
	timeout time.Duration
}

var ErrTimeout = errors.New("nft: no answer from the kernel in time")

func Dial(timeout time.Duration) (*Conn, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	if err != nil {
		return nil, err
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return &Conn{fd: fd, timeout: timeout}, nil
}

func (c *Conn) recv(buf []byte, deadline time.Time) (int, error) {
	for {
		left := time.Until(deadline)
		if left <= 0 {
			return 0, ErrTimeout
		}
		tv := unix.NsecToTimeval(left.Nanoseconds())
		if err := unix.SetsockoptTimeval(c.fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
			return 0, err
		}
		n, _, err := unix.Recvfrom(c.fd, buf, 0)
		if errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN) {
			continue
		}
		return n, err
	}
}

func (c *Conn) Close() error { return unix.Close(c.fd) }

func (c *Conn) Send(bt *Batch) error {
	msg := bt.Bytes()
	deadline := time.Now().Add(c.timeout)
	for {
		err := unix.Sendto(c.fd, msg, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK})
		if !errors.Is(err, unix.EINTR) {
			if err != nil {
				return err
			}
			break
		}
	}
	first, last := bt.Commands()
	pending := map[uint32]bool{}
	for seq := first; seq <= last; seq++ {
		pending[seq] = true
	}
	buf := make([]byte, 1<<16)
	for len(pending) > 0 {
		n, err := c.recv(buf, deadline)
		if err != nil {
			return err
		}
		for b := buf[:n]; len(b) > 0; {
			if len(b) < unix.NLMSG_HDRLEN {
				return ErrReply
			}
			l := int(binary.NativeEndian.Uint32(b))
			if l < unix.NLMSG_HDRLEN || l > len(b) {
				return ErrReply
			}
			typ, seq := binary.NativeEndian.Uint16(b[4:]), binary.NativeEndian.Uint32(b[8:])
			if typ == unix.NLMSG_ERROR {
				if l < unix.NLMSG_HDRLEN+4 {
					return ErrReply
				}
				if code := int32(binary.NativeEndian.Uint32(b[unix.NLMSG_HDRLEN:])); code != 0 {
					return syscall.Errno(-code)
				}
				delete(pending, seq)
			}
			b = b[min((l+3)&^3, len(b)):]
		}
	}
	return nil
}

func (c *Conn) Exists(family uint8, name string, seq uint32) (bool, error) {
	msg := GetTable(seq, family, name)
	for {
		err := unix.Sendto(c.fd, msg, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK})
		if !errors.Is(err, unix.EINTR) {
			if err != nil {
				return false, err
			}
			break
		}
	}
	deadline := time.Now().Add(c.timeout)
	buf := make([]byte, 1<<16)
	found := false
	for {
		n, err := c.recv(buf, deadline)
		if err != nil {
			return false, err
		}
		for b := buf[:n]; len(b) > 0; {
			if len(b) < unix.NLMSG_HDRLEN {
				return false, ErrReply
			}
			l := int(binary.NativeEndian.Uint32(b))
			if l < unix.NLMSG_HDRLEN || l > len(b) {
				return false, ErrReply
			}
			typ, s := binary.NativeEndian.Uint16(b[4:]), binary.NativeEndian.Uint32(b[8:])
			if s == seq {
				switch {
				case typ == unix.NLMSG_ERROR:
					if l < unix.NLMSG_HDRLEN+4 {
						return false, ErrReply
					}
					code := int32(binary.NativeEndian.Uint32(b[unix.NLMSG_HDRLEN:]))
					if code == 0 {
						return found, nil
					}
					if syscall.Errno(-code) == unix.ENOENT {
						return false, nil
					}
					return false, syscall.Errno(-code)
				case typ == subsysNFTables<<8|msgNewTable:
					found = true
				}
			}
			b = b[min((l+3)&^3, len(b)):]
		}
	}
}

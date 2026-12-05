//go:build darwin || linux

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

func typed(name string) ([]byte, error) {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return ask(name, false, "")
	}
	fd, err := syscall.Dup(int(os.Stdin.Fd()))
	if err != nil {
		return nil, err
	}
	syscall.CloseOnExec(fd)
	f := os.NewFile(uintptr(fd), "stdin")
	defer f.Close()
	out := io.Writer(f)
	if _, err := fmt.Fprintf(f, "passphrase for %s: ", name); err != nil {
		out = os.Stderr
		fmt.Fprintf(out, "passphrase for %s: ", name)
	}
	p, err := hidden(f)
	fmt.Fprintln(out)
	return p, err
}

func hidden(f *os.File) ([]byte, error) {
	fd := int(f.Fd())
	old, err := unix.IoctlGetTermios(fd, getTermios)
	if err != nil {
		return nil, err
	}
	t := *old
	t.Lflag &^= unix.ECHO
	t.Lflag |= unix.ICANON | unix.ISIG
	t.Iflag |= unix.ICRNL
	if err := unix.IoctlSetTermios(fd, setTermios, &t); err != nil {
		return nil, err
	}
	defer unix.IoctlSetTermios(fd, setTermios, old)
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	if err != nil {
		return nil, err
	}
	if flags&unix.O_NONBLOCK != 0 {
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETFL, flags&^unix.O_NONBLOCK); err != nil {
			return nil, err
		}
		defer unix.FcntlInt(uintptr(fd), unix.F_SETFL, flags)
	}
	line := make([]byte, 0, 1025)
	b := make([]byte, 1)
	for {
		n, err := unix.Read(fd, b)
		if err == unix.EINTR {
			continue
		}
		if n == 1 {
			switch b[0] {
			case '\n':
				return line, nil
			case '\r':
			case '\b':
				if len(line) > 0 {
					line[len(line)-1] = 0
					line = line[:len(line)-1]
				}
			default:
				line = append(line, b[0])
			}
			if len(line) > 1024 {
				clear(line[:cap(line)])
				return nil, errors.New("the passphrase is too long")
			}
			continue
		}
		if err == nil || err == unix.EIO {
			err = io.EOF
		}
		clear(line[:cap(line)])
		return nil, err
	}
}

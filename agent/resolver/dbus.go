package resolver

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

const (
	msgCall   = 1
	msgReturn = 2
	msgError  = 3

	fieldPath        = 1
	fieldInterface   = 2
	fieldMember      = 3
	fieldErrorName   = 4
	fieldReplySerial = 5
	fieldDestination = 6
	fieldSignature   = 8

	maxMessage = 1 << 16
)

var (
	ErrAuth    = errors.New("resolver: the bus refused authentication")
	ErrMessage = errors.New("resolver: malformed bus message")
)

type BusError struct{ Name, Text string }

func (e *BusError) Error() string { return "resolver: " + e.Name + ": " + e.Text }

type bus struct {
	c      net.Conn
	r      *bufio.Reader
	serial uint32
	until  time.Time
}

func dialBus(path string, uid int, until time.Time) (*bus, error) {
	c, err := net.DialTimeout("unix", path, time.Until(until))
	if err != nil {
		return nil, err
	}
	b := &bus{c: c, r: bufio.NewReader(c), until: until}
	if err := b.auth(uid); err != nil {
		c.Close()
		return nil, err
	}
	if _, err := b.call("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "Hello", "", nil); err != nil {
		c.Close()
		return nil, err
	}
	return b, nil
}

func (b *bus) Close() error { return b.c.Close() }

func (b *bus) auth(uid int) error {
	b.c.SetDeadline(b.until)
	id := hex.EncodeToString([]byte(strconv.Itoa(uid)))
	if _, err := b.c.Write([]byte("\x00AUTH EXTERNAL " + id + "\r\n")); err != nil {
		return err
	}
	line, err := b.r.ReadString('\n')
	if err != nil {
		return err
	}
	if !strings.HasPrefix(line, "OK ") {
		return ErrAuth
	}
	_, err = b.c.Write([]byte("BEGIN\r\n"))
	return err
}

type enc struct{ b []byte }

func (e *enc) pad(n int) {
	for len(e.b)%n != 0 {
		e.b = append(e.b, 0)
	}
}

func (e *enc) byte(v byte) { e.b = append(e.b, v) }

func (e *enc) u32(v uint32) {
	e.pad(4)
	e.b = binary.LittleEndian.AppendUint32(e.b, v)
}

func (e *enc) u16(v uint16) {
	e.pad(2)
	e.b = binary.LittleEndian.AppendUint16(e.b, v)
}

func (e *enc) str(s string) {
	e.u32(uint32(len(s)))
	e.b = append(e.b, s...)
	e.b = append(e.b, 0)
}

func (e *enc) sig(s string) {
	e.b = append(e.b, byte(len(s)))
	e.b = append(e.b, s...)
	e.b = append(e.b, 0)
}

func (e *enc) bool(v bool) {
	if v {
		e.u32(1)
	} else {
		e.u32(0)
	}
}

func (e *enc) array(align int, items func()) {
	e.u32(0)
	at := len(e.b) - 4
	e.pad(align)
	start := len(e.b)
	items()
	binary.LittleEndian.PutUint32(e.b[at:], uint32(len(e.b)-start))
}

func (e *enc) bytes(v []byte) {
	e.u32(uint32(len(v)))
	e.b = append(e.b, v...)
}

func (e *enc) field(code byte, sig, value string) {
	e.pad(8)
	e.byte(code)
	e.sig(sig)
	if sig == "g" {
		e.sig(value)
	} else {
		e.str(value)
	}
}

func message(serial uint32, dest, path, iface, member, signature string, body []byte) []byte {
	e := enc{b: make([]byte, 0, 256+len(body))}
	e.b = append(e.b, 'l', msgCall, 0, 1)
	e.u32(uint32(len(body)))
	e.u32(serial)
	e.array(8, func() {
		e.field(fieldPath, "o", path)
		e.field(fieldInterface, "s", iface)
		e.field(fieldMember, "s", member)
		e.field(fieldDestination, "s", dest)
		if signature != "" {
			e.field(fieldSignature, "g", signature)
		}
	})
	e.pad(8)
	return append(e.b, body...)
}

func (b *bus) call(dest, path, iface, member, signature string, body []byte) ([]byte, error) {
	b.serial++
	serial := b.serial
	b.c.SetDeadline(b.until)
	if _, err := b.c.Write(message(serial, dest, path, iface, member, signature, body)); err != nil {
		return nil, err
	}
	for {
		m, err := b.read()
		if err != nil {
			return nil, err
		}
		if m.replyTo != serial || m.typ != msgReturn && m.typ != msgError {
			continue
		}
		if m.typ == msgError {
			text := ""
			if strings.HasPrefix(m.signature, "s") {
				d := dec{b: m.body}
				text, _ = d.str()
			}
			return nil, &BusError{Name: m.errName, Text: text}
		}
		return m.body, nil
	}
}

type reply struct {
	typ       byte
	serial    uint32
	replyTo   uint32
	member    string
	errName   string
	signature string
	body      []byte
}

func (b *bus) read() (reply, error) {
	var head [16]byte
	if _, err := io.ReadFull(b.r, head[:]); err != nil {
		return reply{}, err
	}
	if head[0] != 'l' || head[3] != 1 {
		return reply{}, ErrMessage
	}
	bodyLen := binary.LittleEndian.Uint32(head[4:])
	fieldsLen := binary.LittleEndian.Uint32(head[12:])
	total := 16 + uint64(fieldsLen)
	total = (total + 7) &^ 7
	total += uint64(bodyLen)
	if total > maxMessage {
		return reply{}, ErrMessage
	}
	msg := make([]byte, total)
	copy(msg, head[:])
	if _, err := io.ReadFull(b.r, msg[16:]); err != nil {
		return reply{}, err
	}
	m := reply{typ: head[1], serial: binary.LittleEndian.Uint32(head[8:])}
	d := dec{b: msg[:16+fieldsLen], off: 16}
	for d.off < len(d.b) {
		d.pad(8)
		code, err := d.byte()
		if err != nil {
			return reply{}, err
		}
		sig, err := d.sig()
		if err != nil {
			return reply{}, err
		}
		switch sig {
		case "u":
			v, err := d.u32()
			if err != nil {
				return reply{}, err
			}
			if code == fieldReplySerial {
				m.replyTo = v
			}
		case "s", "o":
			v, err := d.str()
			if err != nil {
				return reply{}, err
			}
			switch code {
			case fieldErrorName:
				m.errName = v
			case fieldMember:
				m.member = v
			}
		case "g":
			v, err := d.sig()
			if err != nil {
				return reply{}, err
			}
			if code == fieldSignature {
				m.signature = v
			}
		default:
			return reply{}, ErrMessage
		}
	}
	m.body = msg[len(msg)-int(bodyLen):]
	return m, nil
}

type dec struct {
	b   []byte
	off int
}

func (d *dec) pad(n int) {
	for d.off%n != 0 && d.off < len(d.b) {
		d.off++
	}
}

func (d *dec) byte() (byte, error) {
	if d.off >= len(d.b) {
		return 0, ErrMessage
	}
	d.off++
	return d.b[d.off-1], nil
}

func (d *dec) u32() (uint32, error) {
	d.pad(4)
	if d.off+4 > len(d.b) {
		return 0, ErrMessage
	}
	d.off += 4
	return binary.LittleEndian.Uint32(d.b[d.off-4:]), nil
}

func (d *dec) str() (string, error) {
	n, err := d.u32()
	if err != nil {
		return "", err
	}
	if uint64(d.off)+uint64(n)+1 > uint64(len(d.b)) || d.b[d.off+int(n)] != 0 {
		return "", ErrMessage
	}
	s := string(d.b[d.off : d.off+int(n)])
	d.off += int(n) + 1
	return s, nil
}

func (d *dec) sig() (string, error) {
	n, err := d.byte()
	if err != nil {
		return "", err
	}
	if d.off+int(n)+1 > len(d.b) || d.b[d.off+int(n)] != 0 {
		return "", ErrMessage
	}
	s := string(d.b[d.off : d.off+int(n)])
	d.off += int(n) + 1
	return s, nil
}

package mobile

import (
	"os"
	"sync"

	"golang.zx2c4.com/wireguard/tun"
)

const tapOffset = 16

type frame struct {
	buf []byte
	n   int
	err error
}

type taps interface {
	fromSystem(p []byte) bool
	fromTunnel(p []byte) bool
	attach(t *tap)
}

type tap struct {
	tun.Device
	hooks  taps
	frames chan *frame
	free   chan *frame
	closed chan struct{}
	once   sync.Once
}

func newTap(dev tun.Device, mtu, frames int, hooks taps) *tap {
	t := &tap{Device: dev, hooks: hooks, frames: make(chan *frame, frames), free: make(chan *frame, frames), closed: make(chan struct{})}
	for range frames {
		t.free <- &frame{buf: make([]byte, tapOffset+mtu+64)}
	}
	hooks.attach(t)
	go t.read()
	return t
}

func (t *tap) read() {
	bufs, sizes := make([][]byte, 1), make([]int, 1)
	for {
		var f *frame
		select {
		case f = <-t.free:
		case <-t.closed:
			return
		}
		bufs[0] = f.buf
		n, err := t.Device.Read(bufs, sizes, tapOffset)
		if err != nil {
			f.n, f.err = 0, err
			select {
			case t.frames <- f:
			case <-t.closed:
			}
			return
		}
		if n == 0 || sizes[0] == 0 || t.hooks.fromSystem(f.buf[tapOffset:tapOffset+sizes[0]]) {
			t.free <- f
			continue
		}
		f.n, f.err = sizes[0], nil
		select {
		case t.frames <- f:
		case <-t.closed:
			return
		}
	}
}

func (t *tap) inject(p []byte) bool {
	select {
	case f := <-t.free:
		if len(p) > len(f.buf)-tapOffset {
			t.free <- f
			return false
		}
		f.n, f.err = copy(f.buf[tapOffset:], p), nil
		select {
		case t.frames <- f:
			return true
		default:
			t.free <- f
			return false
		}
	default:
		return false
	}
}

func (t *tap) deliver(p []byte) error {
	buf := make([]byte, tapOffset+len(p))
	copy(buf[tapOffset:], p)
	_, err := t.Device.Write([][]byte{buf}, tapOffset)
	return err
}

func (t *tap) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	var f *frame
	select {
	case f = <-t.frames:
	case <-t.closed:
		return 0, os.ErrClosed
	}
	if f.err != nil {
		return 0, f.err
	}
	sizes[0] = copy(bufs[0][offset:], f.buf[tapOffset:tapOffset+f.n])
	t.free <- f
	return 1, nil
}

func (t *tap) Write(bufs [][]byte, offset int) (int, error) {
	n := 0
	for i := range bufs {
		if !t.hooks.fromTunnel(bufs[i][offset:]) {
			bufs[n], bufs[i] = bufs[i], bufs[n]
			n++
		}
	}
	if n == 0 {
		return len(bufs), nil
	}
	if _, err := t.Device.Write(bufs[:n], offset); err != nil {
		return 0, err
	}
	return len(bufs), nil
}

func (t *tap) BatchSize() int { return 1 }

func (t *tap) Close() error {
	t.once.Do(func() { close(t.closed) })
	return t.Device.Close()
}

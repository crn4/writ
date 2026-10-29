package bound

import (
	"context"
	"errors"
	"net"
	"slices"
	"sync"
)

type Dialer struct {
	ifc  *Interfaces
	mu   sync.Mutex
	live []*tracked
	gen  uint64
	dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

func NewDialer(ifc *Interfaces) *Dialer {
	return &Dialer{ifc: ifc, dial: (&net.Dialer{Control: ifc.Control}).DialContext}
}

var ErrRebound = errors.New("bound: the binding changed while dialing")

type tracked struct {
	net.Conn
	d *Dialer
}

func (t *tracked) Close() error {
	t.d.mu.Lock()
	t.d.live = slices.DeleteFunc(t.d.live, func(x *tracked) bool { return x == t })
	t.d.mu.Unlock()
	return t.Conn.Close()
}

func (d *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d.mu.Lock()
	gen := d.gen
	d.mu.Unlock()
	c, err := d.dial(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	t := &tracked{Conn: c, d: d}
	d.mu.Lock()
	defer d.mu.Unlock()
	if gen != d.gen {
		c.Close()
		return nil, ErrRebound
	}
	d.live = append(d.live, t)
	return t, nil
}

func (d *Dialer) Reset() {
	d.mu.Lock()
	live := d.live
	d.live = nil
	d.gen++
	d.mu.Unlock()
	for _, t := range live {
		t.Conn.Close()
	}
}

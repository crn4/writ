package bound

import (
	"context"
	"errors"
	"net"
	"testing"
)

func TestDialerResetClosesLiveConnections(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	d := NewDialer(&Interfaces{})
	kept, err := d.DialContext(context.Background(), "tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	closed, err := d.DialContext(context.Background(), "tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	closed.Close()
	if len(d.live) != 1 {
		t.Fatalf("%d tracked after one closed", len(d.live))
	}
	d.Reset()
	if _, err := kept.Write([]byte("x")); err == nil {
		t.Fatal("a connection opened before the binding changed stayed open")
	}
	if len(d.live) != 0 {
		t.Fatal("tracked after reset")
	}
}

func TestDialDuringResetIsRefused(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	d := NewDialer(&Interfaces{})
	plain := d.dial
	d.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := plain(ctx, network, addr)
		d.Reset()
		return c, err
	}
	if c, err := d.DialContext(context.Background(), "tcp", l.Addr().String()); !errors.Is(err, ErrRebound) || c != nil {
		t.Fatalf("a connection made under the old binding was kept: %v", err)
	}
}

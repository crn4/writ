package tunnel

import (
	"sync/atomic"

	"golang.zx2c4.com/wireguard/tun"
)

type Filter interface {
	Received(b []byte) bool
	Outbound(b []byte) bool
}

type guard struct {
	tun.Device
	f    Filter
	own  atomic.Pointer[own]
	back [][]byte
}

type own struct {
	v6   [16]byte
	v4   [4]byte
	has4 bool
}

func (o *own) local(p []byte) bool {
	switch p[0] >> 4 {
	case 4:
		return o.has4 && len(p) >= 20 && [4]byte(p[16:20]) == o.v4
	case 6:
		return len(p) >= 40 && [16]byte(p[24:40]) == o.v6
	}
	return false
}

func (g *guard) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n, err := g.Device.Read(bufs, sizes, offset)
	o := g.own.Load()
	for i := 0; i < n; i++ {
		if sizes[i] == 0 {
			continue
		}
		p := bufs[i][offset : offset+sizes[i]]
		if o != nil && o.local(p) {
			g.back[0] = bufs[i][:offset+sizes[i]]
			g.Device.Write(g.back, offset)
			sizes[i] = 0
			continue
		}
		if !g.f.Outbound(p) {
			sizes[i] = 0
		}
	}
	return n, err
}

func (g *guard) Write(bufs [][]byte, offset int) (int, error) {
	n := 0
	for i := range bufs {
		if g.f.Received(bufs[i][offset:]) {
			bufs[n], bufs[i] = bufs[i], bufs[n]
			n++
		}
	}
	if n == 0 {
		return 0, nil
	}
	return g.Device.Write(bufs[:n], offset)
}

package tunnel

import "golang.zx2c4.com/wireguard/tun"

type Filter interface {
	Received(b []byte) bool
	Outbound(b []byte) bool
}

type guard struct {
	tun.Device
	f Filter
}

func (g *guard) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n, err := g.Device.Read(bufs, sizes, offset)
	for i := 0; i < n; i++ {
		if sizes[i] > 0 && !g.f.Outbound(bufs[i][offset:offset+sizes[i]]) {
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

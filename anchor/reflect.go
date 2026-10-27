package anchor

import (
	"errors"
	"net"
	"strings"
	"time"

	"github.com/crn4/writ/probe"
)

type reflector struct {
	conn  *net.UDPConn
	rate  float64
	burst float64
	now   func() time.Time
	done  chan struct{}
}

func listenReflect(addr string, rate int) (*reflector, error) {
	ua, err := net.ResolveUDPAddr("udp", strings.TrimPrefix(addr, "udp://"))
	if err != nil {
		return nil, err
	}
	c, err := net.ListenUDP("udp", ua)
	if err != nil {
		return nil, err
	}
	return &reflector{conn: c, rate: float64(rate), burst: float64(rate), now: time.Now, done: make(chan struct{})}, nil
}

func (r *reflector) serve() {
	defer close(r.done)
	var in [probe.Size + 1]byte
	out := make([]byte, 0, probe.Size)
	tokens, last := r.burst, r.now()
	for {
		n, from, err := r.conn.ReadFromUDPAddrPort(in[:])
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			continue
		}
		nonce, ok := probe.ParseRequest(in[:n])
		if !ok {
			continue
		}
		now := r.now()
		tokens = min(r.burst, tokens+now.Sub(last).Seconds()*r.rate)
		last = now
		if tokens < 1 {
			continue
		}
		tokens--
		out = probe.AppendAnswer(out[:0], &nonce, from)
		r.conn.WriteToUDPAddrPort(out, from)
	}
}

func (r *reflector) Close() {
	r.conn.Close()
	<-r.done
}

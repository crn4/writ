package mobile

import (
	"context"
	"crypto/rand"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/crn4/writ/dns"
)

type systemDNS struct {
	servers []netip.AddrPort
}

func parseSystemDNS(list []string, inside func(netip.Addr) bool, max int) (*systemDNS, []string) {
	s := &systemDNS{}
	var dropped []string
	for _, text := range list {
		a, err := netip.ParseAddr(text)
		if err != nil {
			dropped = append(dropped, text)
			continue
		}
		a = a.Unmap()
		if a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() || a.Is6() && inside(a) {
			dropped = append(dropped, text)
			continue
		}
		ap := netip.AddrPortFrom(a, dnsPort)
		if slices.Contains(s.servers, ap) || len(s.servers) == max {
			continue
		}
		s.servers = append(s.servers, ap)
	}
	if len(s.servers) == 0 {
		return nil, dropped
	}
	return s, dropped
}

func (r *resolver) setSystem(list []string) []string {
	s, dropped := parseSystemDNS(list, r.inside, r.systemMax)
	r.system.Store(s)
	return dropped
}

func (r *resolver) systemServers() *systemDNS {
	if r.chosen() {
		return nil
	}
	return r.system.Load()
}

func (r *resolver) forward(q []byte, sys *systemDNS) []byte {
	ctx, cancel := context.WithTimeout(r.ctx, r.systemWait)
	defer cancel()
	out := slices.Clone(q)
	dns.Clamp(out)
	limit := dns.ReplySize(q)
	for i, s := range sys.servers {
		deadline, _ := ctx.Deadline()
		left := time.Until(deadline)
		if left <= 0 {
			return nil
		}
		each, cancelEach := context.WithTimeout(ctx, left/time.Duration(len(sys.servers)-i))
		reply := ask(each, out, s, limit)
		cancelEach()
		if reply != nil {
			return reply
		}
	}
	return nil
}

func ask(ctx context.Context, q []byte, to netip.AddrPort, limit int) []byte {
	var id [2]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil
	}
	copy(q, id[:])
	var d net.Dialer
	c, err := d.DialContext(ctx, "udp", to.String())
	if err != nil {
		return nil
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		c.SetDeadline(deadline)
	}
	if _, err := c.Write(q); err != nil {
		return nil
	}
	buf := make([]byte, limit+1)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return nil
		}
		reply := buf[:n]
		if n < 12 || reply[0] != id[0] || reply[1] != id[1] {
			continue
		}
		if n > limit || reply[2]&0x80 == 0 || !dns.SameQuestion(q, reply) {
			return nil
		}
		return slices.Clone(reply)
	}
}

func (r *resolver) answerSystem(q, reply []byte, client netip.AddrPort) {
	if dns.Unsafe(reply, r.inside) {
		var out [dns.MaxReply]byte
		if reply = dns.ServFail(q, out[:]); reply == nil {
			return
		}
	} else {
		copy(reply[:2], q[:2])
	}
	r.tap.deliver(udp6(r.virtual, client, reply))
}

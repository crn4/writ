package run

import (
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/crn4/writ/agent/bound"
)

type rebinder interface {
	Interfaces() *bound.Interfaces
	Rebind() error
}

type boundAs struct {
	on     bool
	v4, v6 int
}

type boundState struct {
	mu      sync.Mutex
	b       rebinder
	on      bool
	tun     string
	report  func(on bool, epoch byte) error
	epoch   byte
	pending *byte
	idle    func()
	find    func() (v4, v6 int, ok bool)
	done    *boundAs
	host    atomic.Pointer[[]netip.Addr]
}

func (s *boundState) set(on bool) error {
	if s.b == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.on = on
	if s.pending != nil {
		s.epoch, s.pending = *s.pending, nil
	}
	return s.apply()
}

func (s *boundState) refresh() error {
	if s.b == nil {
		return nil
	}
	s.hostAddresses()
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.on && s.done != nil && *s.done == (boundAs{}) {
		return nil
	}
	return s.apply()
}

func (s *boundState) read(epoch byte, changed bool) error {
	if s.b == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if changed || s.pending != nil {
		s.pending = &epoch
		return nil
	}
	s.epoch = epoch
	if s.done == nil {
		return nil
	}
	return s.apply()
}

func (s *boundState) apply() error {
	ifc := s.b.Interfaces()
	if !s.on {
		if s.report != nil {
			if err := s.report(false, s.epoch); err != nil {
				return err
			}
		}
		ifc.Set(0, 0)
		return s.rebind(boundAs{})
	}
	find := s.find
	if find == nil {
		find = primaries
	}
	if v4, v6, ok := find(); ok {
		ifc.Set(v4, v6)
	}
	if err := s.rebind(boundAs{on: true, v4: ifc.Index(false), v6: ifc.Index(true)}); err != nil {
		return err
	}
	if ifc.Index(false) == 0 || ifc.Index(true) == 0 || s.report == nil {
		return nil
	}
	return s.report(true, s.epoch)
}

func (s *boundState) rebind(now boundAs) error {
	if s.done != nil && *s.done == now {
		return nil
	}
	s.done = nil
	if err := s.b.Rebind(); err != nil {
		return err
	}
	if s.idle != nil {
		s.idle()
	}
	s.done = &now
	return nil
}

func (s *boundState) tunnel() func(network, address string, c syscall.RawConn) error {
	if s.b == nil {
		return nil
	}
	ifc, err := net.InterfaceByName(s.tun)
	if err != nil {
		return nil
	}
	return func(network, _ string, c syscall.RawConn) error {
		return bound.To(c, strings.HasSuffix(network, "6"), ifc.Index)
	}
}

func (s *boundState) hostAddresses() {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return
	}
	out := make([]netip.Addr, 0, len(addrs))
	for _, x := range addrs {
		if ipn, ok := x.(*net.IPNet); ok {
			if a, ok := netip.AddrFromSlice(ipn.IP); ok {
				out = append(out, a.Unmap())
			}
		}
	}
	s.host.Store(&out)
}

func (s *boundState) local(a netip.Addr) bool {
	p := s.host.Load()
	return p != nil && slices.Contains(*p, a.Unmap())
}

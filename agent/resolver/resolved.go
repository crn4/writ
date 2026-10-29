package resolver

import (
	"net"
	"net/netip"
	"time"

	"github.com/crn4/writ/codec"
)

const (
	resolve1     = "org.freedesktop.resolve1"
	resolvePath  = "/org/freedesktop/resolve1"
	manager      = "org.freedesktop.resolve1.Manager"
	linkIface    = "org.freedesktop.resolve1.Link"
	properties   = "org.freedesktop.DBus.Properties"
	afInet       = 2
	afInet6      = 10
	standardPort = 53
)

type Resolved struct {
	bus     string
	ifname  string
	domain  string
	port    uint16
	uid     int
	timeout time.Duration
	until   time.Time
	b       *bus
	index   int32
	applied bool
	served  []netip.Addr
	exit    bool
}

func NewResolved(busPath, ifname string, label []byte, port uint16, uid int, timeout time.Duration) (*Resolved, error) {
	if !codec.ValidLabel(label) {
		return nil, ErrLabel
	}
	return &Resolved{bus: busPath, ifname: ifname, domain: string(label) + ".internal", port: port, uid: uid, timeout: timeout}, nil
}

func (r *Resolved) Integrate(served []netip.Addr) error {
	r.served = append(r.served[:0], served...)
	r.start()
	return r.apply()
}

func (r *Resolved) SetExit(on bool) error {
	if r.exit == on {
		return nil
	}
	r.exit = on
	if len(r.served) == 0 {
		return nil
	}
	r.start()
	return r.apply()
}

func (r *Resolved) Refresh() error {
	if len(r.served) == 0 {
		return nil
	}
	r.start()
	if ok, err := r.linked(); err == nil && ok {
		return nil
	}
	return r.apply()
}

func (r *Resolved) Close() error {
	if !r.applied {
		return nil
	}
	r.applied = false
	r.start()
	var e enc
	e.u32(uint32(r.index))
	_, err := r.call(resolvePath, manager, "RevertLink", "i", e.b)
	if r.b != nil {
		r.b.Close()
		r.b = nil
	}
	if _, gone := err.(*BusError); gone {
		return nil
	}
	return err
}

func (r *Resolved) start() {
	r.until = time.Now().Add(r.timeout)
	if r.b != nil {
		r.b.until = r.until
	}
}

func (r *Resolved) connect() error {
	if r.b != nil {
		return nil
	}
	b, err := dialBus(r.bus, r.uid, r.until)
	if err != nil {
		return err
	}
	r.b = b
	return nil
}

func (r *Resolved) call(path, iface, member, signature string, body []byte) ([]byte, error) {
	if err := r.connect(); err != nil {
		return nil, err
	}
	out, err := r.b.call(resolve1, path, iface, member, signature, body)
	if _, refused := err.(*BusError); err != nil && !refused {
		r.b.Close()
		r.b = nil
	}
	return out, err
}

func (r *Resolved) linked() (bool, error) {
	var e enc
	e.u32(uint32(r.index))
	body, err := r.call(resolvePath, manager, "GetLink", "i", e.b)
	if err != nil {
		return false, err
	}
	d := dec{b: body}
	link, err := d.str()
	if err != nil {
		return false, err
	}
	var q enc
	q.str(linkIface)
	q.str("Domains")
	if body, err = r.call(link, properties, "Get", "ss", q.b); err != nil {
		return false, err
	}
	ok, err := hasDomain(body, r.domain)
	if err != nil || !ok {
		return ok, err
	}
	dot, err := hasDomain(body, ".")
	return err == nil && dot == r.exit, err
}

func hasDomain(variant []byte, domain string) (bool, error) {
	d := dec{b: variant}
	if sig, err := d.sig(); err != nil || sig != "a(sb)" {
		return false, ErrMessage
	}
	n, err := d.u32()
	if err != nil || uint64(d.off)+uint64(n) > uint64(len(d.b)) {
		return false, ErrMessage
	}
	d.pad(8)
	end := d.off + int(n)
	found := false
	for d.off < end {
		d.pad(8)
		name, err := d.str()
		if err != nil {
			return false, err
		}
		route, err := d.u32()
		if err != nil {
			return false, err
		}
		found = found || name == domain && route == 1
	}
	return found, nil
}

func (r *Resolved) apply() error {
	ifc, err := net.InterfaceByName(r.ifname)
	if err != nil {
		return err
	}
	r.index = int32(ifc.Index)
	for _, c := range r.calls() {
		_, err := r.call(resolvePath, manager, c.member, c.signature, c.body)
		if err == nil {
			r.applied = true
			continue
		}
		if _, refused := err.(*BusError); !refused || c.required {
			return err
		}
	}
	return nil
}

type linkCall struct {
	member, signature string
	body              []byte
	required          bool
}

func (r *Resolved) calls() []linkCall {
	index := func() *enc {
		e := &enc{}
		e.u32(uint32(r.index))
		return e
	}
	dns := index()
	member, signature := "SetLinkDNS", "ia(iay)"
	if r.port != standardPort {
		member, signature = "SetLinkDNSEx", "ia(iayqs)"
	}
	dns.array(8, func() {
		for _, a := range r.served {
			dns.pad(8)
			if a.Is4() {
				dns.u32(afInet)
				b := a.As4()
				dns.bytes(b[:])
			} else {
				dns.u32(afInet6)
				b := a.As16()
				dns.bytes(b[:])
			}
			if r.port != standardPort {
				dns.u16(r.port)
				dns.str("")
			}
		}
	})
	domains := index()
	domains.array(8, func() {
		domains.pad(8)
		domains.str(r.domain)
		domains.bool(true)
		if r.exit {
			domains.pad(8)
			domains.str(".")
			domains.bool(true)
		}
	})
	route := index()
	route.bool(r.exit)
	setting := func(member string) linkCall {
		e := index()
		e.str("no")
		return linkCall{member, "is", e.b, false}
	}
	return []linkCall{
		{member, signature, dns.b, true},
		{"SetLinkDomains", "ia(sb)", domains.b, true},
		{"SetLinkDefaultRoute", "ib", route.b, false},
		setting("SetLinkLLMNR"), setting("SetLinkMulticastDNS"), setting("SetLinkDNSSEC"), setting("SetLinkDNSOverTLS"),
	}
}

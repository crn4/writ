package clientroute

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"

	"github.com/crn4/writ/agent/pf"
	"github.com/crn4/writ/agent/rtsock"
	"golang.org/x/sys/unix"
)

var (
	exitHalves = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("128.0.0.0/1"),
		netip.MustParsePrefix("::/1"), netip.MustParsePrefix("8000::/1")}
)

func ctl(c *Config) *pf.Ctl { return &pf.Ctl{Timeout: c.Timeout} }

func linked(w *Want) (string, bool) {
	if w.Link != 0 {
		if ifc, err := net.InterfaceByIndex(int(w.Link)); err == nil {
			return ifc.Name, true
		}
	}
	return "", false
}

func vmnet(c *Config) []pf.Bridge {
	ifcs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []pf.Bridge
	for _, ifc := range ifcs {
		n, err := strconv.Atoi(strings.TrimPrefix(ifc.Name, "bridge"))
		if !strings.HasPrefix(ifc.Name, "bridge") || err != nil || n < 100 || !virtualOnly(c, ifc.Name) {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		br := pf.Bridge{Name: ifc.Name}
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				ones, _ := ipn.Mask.Size()
				if ip, ok := netip.AddrFromSlice(ipn.IP); ok && ip.Unmap().Is4() {
					if p := netip.PrefixFrom(ip.Unmap(), ones).Masked(); LocalPrefix(c, p) {
						br.Subnets = append(br.Subnets, p)
					}
				}
			}
		}
		if len(br.Subnets) > 0 {
			out = append(out, br)
		}
	}
	return out
}

func virtualOnly(c *Config, name string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), c.Timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/sbin/ifconfig", name).Output()
	return err == nil && VirtualMembers(string(out))
}

func VirtualMembers(ifconfig string) bool {
	n := 0
	for _, l := range strings.Split(ifconfig, "\n") {
		f := strings.Fields(l)
		if len(f) < 2 || f[0] != "member:" {
			continue
		}
		if !strings.HasPrefix(f[1], "vmenet") {
			return false
		}
		n++
	}
	return n > 0
}

func pfRules(c *Config, w *Want) (*pf.Rules, error) {
	tun, ok := linked(w)
	if !ok {
		tun = c.Interface
	}
	r := &pf.Rules{Tun: tun, Child: c.UID, Network: network(c), V4: w.V4, V6: w.V6, Exit: w.Exit,
		Resolvers: c.Resolvers, DNSPort: c.DNSPort}
	if w.Exit {
		r.Bridges = vmnet(c)
	} else {
		r.Chosen = w.Prefixes
	}
	if c.Gateway {
		ifcs, err := interfaces()
		if err != nil {
			return nil, fmt.Errorf("gateway: interfaces: %w", err)
		}
		r.Gateway = forwarding(ifcs, tun, ok, func(name string) bool { return virtualOnly(c, name) })
	}
	return r, nil
}

func session() string {
	s, err := unix.Sysctl("kern.bootsessionuuid")
	if err != nil {
		return ""
	}
	return s
}

func savedToken(c *Config) (string, bool) {
	b, err := os.ReadFile(c.State)
	if err != nil {
		return "", false
	}
	f := strings.Fields(string(b))
	if len(f) != 2 || f[0] != session() || f[0] == "" {
		return "", false
	}
	return f[1], true
}

func keepToken(enabled, saved bool, refs, token string) bool {
	return enabled && saved && pf.Referenced(refs, token)
}

func killing(st pf.Status, loaded string) bool {
	return st.Enabled && st.Hooked(true) && pf.Killing(loaded)
}

func hold(c *Config, k *pf.Ctl, enabled bool) error {
	if c.State == "" {
		return errors.New("clientroute: no state file for the pf token")
	}
	old, ok := savedToken(c)
	if refs, err := k.References(); err == nil && keepToken(enabled, ok, refs, old) {
		return nil
	}
	tok, err := k.Enable()
	if err != nil {
		return err
	}
	if ok && old != tok {
		k.Release(old)
	}
	return os.WriteFile(c.State, []byte(session()+" "+tok+"\n"), 0o600)
}

func enforce(c *Config, r *pf.Rules) (bool, error) {
	k := ctl(c)
	st, err := k.Status()
	if err != nil {
		return false, err
	}
	loaded, _ := k.Loaded()
	enforced := killing(st, loaded)
	held := hold(c, k, st.Enabled)
	if held != nil && !st.Enabled {
		return false, held
	}
	if err := k.Load(r.Text()); err != nil {
		return false, errors.Join(held, err)
	}
	var flushed error
	if r.Exit && !enforced {
		flushed = k.FlushStates()
	}
	if !st.Hooked(r.Exit) {
		return true, errors.Join(held, flushed, ErrNotHooked)
	}
	return true, errors.Join(held, flushed)
}

func tunnelRoutes(w *Want) []netip.Prefix {
	switch {
	case !w.Bound:
		return nil
	case w.Exit && w.V4.IsValid():
		return exitHalves
	case w.Exit:
		return exitHalves[2:]
	}
	return w.Prefixes
}

func scopedFor(routes []netip.Prefix, have []rtsock.Route) []rtsock.Route {
	if len(routes) == 0 {
		return nil
	}
	return rtsock.WantScoped(have)
}

func tunnel(w *Want) error {
	have, err := rtsock.Dump()
	if err != nil {
		return err
	}
	want := tunnelRoutes(w)
	if w.Link == 0 {
		want = nil
	}
	sAdd, sDel := rtsock.PlanScoped(scopedFor(want, have), have)
	sFirst, sDel := rtsock.Displaced(sAdd, sDel)
	var errs []error
	for i := range sFirst {
		if err := rtsock.DeleteScoped(&sFirst[i]); err != nil && !errors.Is(err, unix.ESRCH) {
			errs = append(errs, err)
		}
	}
	for i := range sAdd {
		if err := rtsock.AddScoped(&sAdd[i]); err != nil && !errors.Is(err, unix.EEXIST) {
			errs = append(errs, err)
		}
	}
	if w.Link != 0 {
		add, del := rtsock.Plan(want, int(w.Link), have)
		for _, p := range del {
			if err := rtsock.Delete(p, int(w.Link)); err != nil && !errors.Is(err, unix.ESRCH) {
				errs = append(errs, err)
			}
		}
		for _, p := range add {
			if err := added(p, rtsock.Add(p, int(w.Link))); err != nil {
				errs = append(errs, err)
			}
		}
	}
	handover, drop := rtsock.Abandoned(sDel, have)
	for i := range handover {
		if err := rtsock.HandOver(&handover[i]); err != nil && !errors.Is(err, unix.ESRCH) {
			errs = append(errs, err)
		}
	}
	for i := range drop {
		if err := rtsock.DeleteScoped(&drop[i]); err != nil && !errors.Is(err, unix.ESRCH) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func Refresh(w *Want) error { return tunnel(w) }

func added(p netip.Prefix, err error) error {
	if errors.Is(err, unix.EEXIST) {
		return fmt.Errorf("%w: %s", ErrConflict, p)
	}
	return err
}

func Apply(c *Config, w *Want) error {
	r, err := pfRules(c, w)
	if err != nil {
		return err
	}
	if !w.Exit {
		err := tunnel(w)
		_, perr := enforce(c, r)
		return errors.Join(err, perr)
	}
	loaded, err := enforce(c, r)
	if !loaded && w.Bound {
		return err
	}
	return errors.Join(err, tunnel(w))
}

func Unrouted(w *Want) (bool, error) {
	if w.Link == 0 {
		return true, nil
	}
	have, err := rtsock.Dump()
	if err != nil {
		return false, err
	}
	return len(rtsock.Ours(have, int(w.Link))) == 0, nil
}

func settledHalves(loaded string) []netip.Prefix {
	if strings.Contains(loaded, "<writ-nodns4>") {
		return exitHalves
	}
	return exitHalves[2:]
}

func Settled(c *Config, prefixes []netip.Prefix, exit bool) (bool, error) {
	k := ctl(c)
	st, err := k.Status()
	if err != nil {
		return false, err
	}
	loaded, err := k.Loaded()
	if err != nil {
		return false, err
	}
	if !st.Enabled || !st.Hooked(exit) || loaded == "" || pf.Killing(loaded) != exit {
		return false, nil
	}
	if exit {
		prefixes = settledHalves(loaded)
	}
	have, err := rtsock.Dump()
	if err != nil {
		return false, err
	}
	return onOneTunnel(prefixes, have, func(index int) bool {
		ifc, err := net.InterfaceByIndex(index)
		return err == nil && ifc.Flags&net.FlagUp != 0
	}), nil
}

func onOneTunnel(prefixes []netip.Prefix, have []rtsock.Route, up func(int) bool) bool {
	index := -1
	for _, p := range prefixes {
		i := slices.IndexFunc(have, func(r rtsock.Route) bool { return r.Prefix == p && r.Ours && !r.Scoped })
		if i < 0 || index >= 0 && have[i].Index != index {
			return false
		}
		index = have[i].Index
	}
	return index < 0 || up(index)
}

func EnsureGuard(c *Config, pinned *Want) error {
	loaded, err := ctl(c).Loaded()
	if err != nil {
		return err
	}
	r, err := pfRules(c, keepKilling(pinned, loaded))
	if err != nil {
		return err
	}
	_, err = enforce(c, r)
	return err
}

func keepKilling(pinned *Want, loaded string) *Want {
	return &Want{V4: pinned.V4, V6: pinned.V6, Link: pinned.Link, Exit: pf.Killing(loaded)}
}

func GatewayReady(c *Config) (bool, error) {
	k := ctl(c)
	st, err := k.Status()
	if err != nil {
		return false, err
	}
	loaded, err := k.Loaded()
	if err != nil {
		return false, err
	}
	return st.Gateway(loaded), nil
}

func Remove(c *Config) error {
	k := ctl(c)
	err := errors.Join(tunnel(&Want{}), k.Clear())
	if tok, ok := savedToken(c); ok {
		k.Release(tok)
	}
	if rerr := os.Remove(c.State); rerr != nil && !os.IsNotExist(rerr) {
		err = errors.Join(err, rerr)
	}
	return err
}

func Verify(c *Config, w *Want) error { return nil }

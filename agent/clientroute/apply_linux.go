package clientroute

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"github.com/crn4/writ/agent/nft"

	"github.com/crn4/writ/agent/rtnl"
	"golang.org/x/sys/unix"
)

func current(conn *rtnl.Conn, table uint32) ([]rtnl.Route, []rtnl.Rule, error) {
	for range 3 {
		routes, rules, err := dump(conn, table)
		if !errors.Is(err, rtnl.ErrInterrupted) {
			return routes, rules, err
		}
	}
	return nil, nil, rtnl.ErrInterrupted
}

func dump(conn *rtnl.Conn, table uint32) ([]rtnl.Route, []rtnl.Rule, error) {
	var routes []rtnl.Route
	var rules []rtnl.Rule
	for _, v6 := range []bool{false, true} {
		seq := conn.Next()
		msgs, err := conn.Dump(rtnl.DumpRoutes(nil, seq, v6, table), seq)
		if err != nil {
			return nil, nil, err
		}
		for i := range msgs {
			if !rtnl.IsRoute(&msgs[i]) {
				continue
			}
			r, err := rtnl.ParseRoute(msgs[i].Body)
			if err != nil {
				return nil, nil, err
			}
			routes = append(routes, r)
		}
		seq = conn.Next()
		if msgs, err = conn.Dump(rtnl.DumpRules(nil, seq, v6), seq); err != nil {
			return nil, nil, err
		}
		for i := range msgs {
			if !rtnl.IsRule(&msgs[i]) {
				continue
			}
			r, err := rtnl.ParseRule(msgs[i].Body)
			if err != nil {
				return nil, nil, err
			}
			rules = append(rules, r)
		}
	}
	return routes, rules, nil
}

func gone(err error) bool { return errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ESRCH) }

func Apply(c *Config, want *Want) error {
	k, err := kernel(c)
	if err != nil {
		return err
	}
	w := *want
	w.Local = k.Local()
	if err := ruleset(c, &w, k); err != nil {
		return err
	}
	conn, err := rtnl.Dial(c.Timeout)
	if err != nil {
		return err
	}
	defer conn.Close()
	routes, rules, err := current(conn, c.Table)
	if err != nil {
		return err
	}
	o := Plan(c, &w, routes, rules)
	if len(w.Prefixes) > 0 {
		if err := loosen(c); err != nil {
			return err
		}
	}
	slices.SortStableFunc(o.AddRoutes, func(a, b rtnl.Route) int {
		if a.Unreachable == b.Unreachable {
			return 0
		}
		if a.Unreachable {
			return -1
		}
		return 1
	})
	for i := range o.AddRoutes {
		seq := conn.Next()
		if err := conn.Do(rtnl.AddRoute(nil, seq, &o.AddRoutes[i]), seq); err != nil {
			return err
		}
	}
	for i := range o.AddRules {
		seq := conn.Next()
		if err := conn.Do(rtnl.AddRule(nil, seq, &o.AddRules[i]), seq); err != nil && !errors.Is(err, unix.EEXIST) {
			return err
		}
	}
	for i := range o.DelRules {
		seq := conn.Next()
		if err := conn.Do(rtnl.DelRule(nil, seq, &o.DelRules[i]), seq); err != nil && !gone(err) {
			return err
		}
	}
	for i := range o.DelRoutes {
		seq := conn.Next()
		if err := conn.Do(rtnl.DelRoute(nil, seq, &o.DelRoutes[i]), seq); err != nil && !gone(err) {
			return err
		}
	}
	if len(w.Prefixes) == 0 {
		return restore(c)
	}
	return nil
}

func kernel(c *Config) (*Kernel, error) {
	k := &Kernel{DHCP: dhcpPrivileged(c)}
	base := filepath.Join(c.Sys, "class/net")
	entries, err := os.ReadDir(base)
	if err != nil {
		return nil, err
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	physical, ported := map[string]bool{}, map[string]bool{}
	var bridges []string
	for _, e := range entries {
		name, dir := e.Name(), filepath.Join(base, e.Name())
		if _, err := os.Stat(filepath.Join(dir, "bridge")); err == nil {
			bridges = append(bridges, name)
		}
		if _, err := os.Stat(filepath.Join(dir, "brport")); err != nil {
			continue
		}
		master := ""
		if m, err := os.Readlink(filepath.Join(dir, "master")); err == nil {
			master = filepath.Base(m)
			ported[master] = true
		}
		info, err := unix.IoctlGetEthtoolDrvinfo(fd, name)
		if err == nil && (unix.ByteSliceToString(info.Driver[:]) == "veth" || unix.ByteSliceToString(info.Driver[:]) == "tun") {
			continue
		}
		k.Physical = append(k.Physical, name)
		physical[master] = true
	}
	conn, err := rtnl.Dial(c.Timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	var addrs []rtnl.Addr
	for _, v6 := range []bool{false, true} {
		seq := conn.Next()
		msgs, err := conn.Dump(rtnl.DumpAddrs(nil, seq, v6), seq)
		if err != nil {
			return nil, err
		}
		for i := range msgs {
			if !rtnl.IsAddr(&msgs[i]) {
				continue
			}
			if a, err := rtnl.ParseAddr(msgs[i].Body); err == nil {
				addrs = append(addrs, a)
			}
		}
	}
	for _, b := range bridges {
		if !Virtual(physical[b], ported[b]) {
			continue
		}
		br := Bridge{Name: b}
		if ifc, err := net.InterfaceByName(b); err == nil {
			for _, a := range addrs {
				if a.Index == uint32(ifc.Index) && a.Permanent && LocalPrefix(c, a.Prefix) {
					br.Local = append(br.Local, a.Prefix.Masked())
				}
			}
		}
		k.Virtual = append(k.Virtual, br)
	}
	return k, nil
}

func ruleset(c *Config, w *Want, k *Kernel) error {
	conn, err := nft.Dial(c.Timeout)
	if err != nil {
		return err
	}
	defer conn.Close()
	seq := uint32(time.Now().UnixNano())
	if err := conn.Send(Ruleset(c, w, k, seq)); err != nil {
		return err
	}
	if !w.Exit {
		conn.Send(BridgeRemoval(seq + 100))
	}
	return nil
}

func Settled(c *Config, prefixes []netip.Prefix, exit bool) (bool, error) {
	conn, err := rtnl.Dial(c.Timeout)
	if err != nil {
		return false, err
	}
	defer conn.Close()
	routes, rules, err := current(conn, c.Table)
	if err != nil {
		return false, err
	}
	if !blocking(c, prefixes, routes, rules) {
		return false, nil
	}
	nc, err := nft.Dial(c.Timeout)
	if err != nil {
		return false, err
	}
	defer nc.Close()
	guard, err := nc.Exists(nft.FamilyInet, Guard, uint32(time.Now().UnixNano()))
	if err != nil {
		return false, err
	}
	killed, err := nc.Exists(nft.FamilyInet, Exit, uint32(time.Now().UnixNano())+1)
	return err == nil && guard && killed == exit, err
}

func EnsureGuard(c *Config, pinned *Want) error {
	conn, err := nft.Dial(c.Timeout)
	if err != nil {
		return err
	}
	defer conn.Close()
	return conn.Send(GuardOnly(c, pinned, dhcpPrivileged(c), uint32(time.Now().UnixNano())))
}

func dhcpPrivileged(c *Config) bool {
	v, err := read(filepath.Join(c.Root, "net/ipv4/ip_unprivileged_port_start"))
	if err != nil {
		return false
	}
	n, err := strconv.Atoi(v)
	return err == nil && n > 547
}

func Remove(c *Config) error {
	if err := Apply(c, &Want{}); err != nil {
		return err
	}
	conn, err := nft.Dial(c.Timeout)
	if err != nil {
		return err
	}
	defer conn.Close()
	seq := uint32(time.Now().UnixNano())
	conn.Send(BridgeRemoval(seq + 100))
	return conn.Send(Removal(seq))
}

func Unrouted(w *Want) (bool, error) { return true, nil }

func Refresh(w *Want) error { return nil }

func Verify(c *Config, w *Want) error {
	ok, err := Settled(c, w.Prefixes, w.Exit)
	if err != nil {
		return err
	}
	if !ok {
		return ErrNotInstalled
	}
	return nil
}

package clientroute

import (
	"errors"
	"net/netip"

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

func Apply(c *Config, w *Want) error {
	conn, err := rtnl.Dial(c.Timeout)
	if err != nil {
		return err
	}
	defer conn.Close()
	routes, rules, err := current(conn, c.Table)
	if err != nil {
		return err
	}
	o := Plan(c, w, routes, rules)
	if len(w.Prefixes) > 0 {
		if err := loosen(c); err != nil {
			return err
		}
	}
	for i := range o.AddRules {
		seq := conn.Next()
		if err := conn.Do(rtnl.AddRule(nil, seq, &o.AddRules[i]), seq); err != nil && !errors.Is(err, unix.EEXIST) {
			return err
		}
	}
	for i := range o.AddRoutes {
		seq := conn.Next()
		if err := conn.Do(rtnl.AddRoute(nil, seq, &o.AddRoutes[i]), seq); err != nil {
			return err
		}
	}
	for i := range o.DelRoutes {
		seq := conn.Next()
		if err := conn.Do(rtnl.DelRoute(nil, seq, &o.DelRoutes[i]), seq); err != nil && !gone(err) {
			return err
		}
	}
	for i := range o.DelRules {
		seq := conn.Next()
		if err := conn.Do(rtnl.DelRule(nil, seq, &o.DelRules[i]), seq); err != nil && !gone(err) {
			return err
		}
	}
	if len(w.Prefixes) == 0 {
		return restore(c)
	}
	return nil
}

func Settled(c *Config, prefixes []netip.Prefix) (bool, error) {
	conn, err := rtnl.Dial(c.Timeout)
	if err != nil {
		return false, err
	}
	defer conn.Close()
	routes, rules, err := current(conn, c.Table)
	if err != nil {
		return false, err
	}
	return blocking(c, prefixes, routes, rules), nil
}

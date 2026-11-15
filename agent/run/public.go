package run

import (
	"net"
	"time"

	"github.com/crn4/writ/agent/buildinfo"
	"github.com/crn4/writ/agent/peerview"
	"github.com/crn4/writ/agent/statusd"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/dns"
)

func (a *Agent) setView(c *dataplane.Config, names *dns.Table, protocol uint64) {
	a.view.Store(peerview.New(c, names, protocol))
}

func (a *Agent) Public() statusd.Status {
	st := a.d.Status()
	out := statusd.Status{Version: buildinfo.Revision(), Network: a.network, Fresh: st.Fresh, FreshLeft: int64(a.gate.Left().Seconds()), Up: st.Up,
		Height: st.Height, DNS: a.dnsState(), Error: st.Err, Code: st.Code}
	if at, ok := a.gate.LastRound(); !at.IsZero() {
		out.LastRound, out.RoundOK = at.Unix(), ok
	}
	out.Anchors = statusd.Anchors(a.anchorURLs(), a.gate.Tries(nil))
	v := a.view.Load()
	if v == nil {
		return out
	}
	out.Name, out.IPv6, out.IPv4, out.Protocol = v.Name, v.IPv6, v.IPv4, v.Protocol
	if !st.Up {
		return out
	}
	stats, err := a.tun.Stats(nil)
	if err != nil {
		a.log.Warn("peer statistics", "err", err)
	}
	out.Peers = v.Peers(stats, time.Now(), time.Duration(a.cfg.Status.Online))
	return out
}

func (a *Agent) anchorURLs() []string {
	urls := make([]string, len(a.cfg.Anchors))
	for i, an := range a.cfg.Anchors {
		urls[i] = an.URL
	}
	return urls
}

func (a *Agent) ServeStatus(l net.Listener) error {
	sc := &a.cfg.Status
	reader, err := statusd.Reader(sc.User)
	if err != nil {
		return err
	}
	s, err := statusd.New(l, a, statusd.Config{Timeout: time.Duration(sc.Timeout), Write: time.Duration(sc.Write), Clients: sc.MaxClients, Refresh: time.Duration(sc.Refresh),
		Reader: reader}, a.log)
	if err != nil {
		return err
	}
	a.status = s
	return nil
}

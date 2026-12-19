package run

import (
	"log/slog"
	"net"
	"time"

	"github.com/crn4/writ/agent/buildinfo"
	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/peerview"
	"github.com/crn4/writ/agent/statusd"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/dns"
	"github.com/crn4/writ/follow"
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
	out.Anchors = statusd.Anchors(a.gate.Tries(nil))
	out.Snapshot, out.StopsAt = a.chain.Stranding()
	out.Code, out.Error = follow.WithUpgrade(out.Code, out.Error, a.chain.NeedsUpdate())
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

func StatusServer(cfg *config.Config, l net.Listener, src statusd.Source, log *slog.Logger) (*statusd.Server, error) {
	sc := &cfg.Status
	reader, err := statusd.Reader(sc.User)
	if err != nil {
		return nil, err
	}
	return statusd.New(l, src, statusd.Config{Timeout: time.Duration(sc.Timeout), Write: time.Duration(sc.Write), Clients: sc.MaxClients, Refresh: time.Duration(sc.Refresh),
		Reader: reader}, log)
}

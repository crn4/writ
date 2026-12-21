package config

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/authz"
	"github.com/crn4/writ/bundle"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/genesis"
	"io"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/crn4/writ/endpoint"
	"github.com/crn4/writ/params"
)

var ErrInvalid = errors.New("agent config: invalid value")

const MinStrandedPause = Duration(10 * time.Second)

type Duration time.Duration

func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(time.Duration(d).String()) }

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

type Anchor struct {
	URL     string       `json:"url"`
	Key     *genesis.Key `json:"key,omitempty"`
	Reflect string       `json:"reflect,omitempty"`
	Relay   string       `json:"relay,omitempty"`
}

type Light struct {
	TrustHeight      int64    `json:"trust_height"`
	TrustHash        string   `json:"trust_hash"`
	TrustPeriod      Duration `json:"trust_period"`
	ClockDrift       Duration `json:"clock_drift"`
	Timeout          Duration `json:"timeout"`
	HeadTimeout      Duration `json:"head_timeout"`
	MaxAnswer        int64    `json:"max_answer"`
	MaxStatus        int64    `json:"max_status"`
	Snapshot         bool     `json:"snapshot"`
	MaxSnapshot      int64    `json:"max_snapshot"`
	SnapshotFor      Duration `json:"snapshot_timeout"`
	RetryPause       Duration `json:"snapshot_pause"`
	RetryMax         Duration `json:"snapshot_pause_max"`
	BesideRounds     int      `json:"snapshot_beside_rounds"`
	StrandedPause    Duration `json:"snapshot_stranded_pause"`
	StrandedPauseMax Duration `json:"snapshot_stranded_pause_max"`
}

type Freshness struct {
	TTL      Duration `json:"ttl"`
	Slack    Duration `json:"slack"`
	Timeout  Duration `json:"timeout"`
	Lag      Duration `json:"lag"`
	Window   Duration `json:"window"`
	PPM      uint64   `json:"drift_ppm"`
	LogEvery Duration `json:"log_every"`
}

func (f *Freshness) Answered() Duration {
	return Duration(fresh.Answered(time.Duration(f.Timeout)))
}

func (f *Freshness) DriftFloor() Duration {
	return f.Lag + f.Answered() + Duration(2*time.Duration(f.PPM)*time.Duration(f.Window)/1_000_000)
}

func (f *Freshness) LagWithinProtocol() bool {
	return f.Lag <= Duration(fresh.DefaultLag*time.Second)
}

func (f *Freshness) Rule(trust Duration) fresh.RuleParams {
	s := func(d Duration) uint64 { return uint64(time.Duration(d) / time.Second) }
	return fresh.RuleParams{TTL: s(f.TTL), Eps: s(f.Slack), Lag: s(f.Lag), Window: s(f.Window), PPM: f.PPM, Trust: s(trust)}
}

type Filter struct {
	Capacity      int      `json:"capacity"`
	PerPeer       int      `json:"per_peer"`
	IdleTCP       Duration `json:"idle_tcp"`
	IdleTCPClosed Duration `json:"idle_tcp_closed"`
	IdleUDP       Duration `json:"idle_udp"`
	IdleICMP      Duration `json:"idle_icmp"`
	Frags         int      `json:"fragments"`
	FragPeer      int      `json:"fragments_per_peer"`
	FragIdle      Duration `json:"fragment_idle"`
}

type Loop struct {
	Tick  Duration `json:"tick"`
	Sweep Duration `json:"sweep"`
	Step  Duration `json:"step"`
}

type Tunnel struct {
	Interface  string   `json:"interface"`
	MTU        int      `json:"mtu"`
	ListenPort uint16   `json:"listen_port"`
	Keepalive  Duration `json:"keepalive"`
	Retry      Duration `json:"handshake_retry"`
	Buffer     int      `json:"socket_buffer"`
	Endpoints  int      `json:"endpoint_cache"`
}

type Endpoints struct {
	Interval   Duration `json:"interval"`
	Gap        Duration `json:"round_gap"`
	PublishGap Duration `json:"publish_gap"`
	Timeout    Duration `json:"timeout"`
	Probe      Duration `json:"probe_timeout"`
	Switch     Duration `json:"switch"`
	Session    Duration `json:"session"`
	Direct     Duration `json:"direct_retry"`
	Keepalive  Duration `json:"relay_keepalive"`
	Settle     Duration `json:"settle"`
	PingWindow Duration `json:"ping_window"`
	PongRate   float64  `json:"pongs_per_second"`
	Discover   bool     `json:"discover"`
	Skip       []string `json:"skip_interfaces"`
	Advertise  []string `json:"advertise"`
	Loopback   bool     `json:"loopback"`
	MaxAnswer  int64    `json:"max_answer"`
	MaxTargets int      `json:"max_targets"`
	RelayPort  uint16   `json:"relay_port"`
	ReflexHold int      `json:"reflexive_hold"`
}

type Control struct {
	Socket     string   `json:"socket"`
	Allow      []uint32 `json:"allow"`
	MaxClients int      `json:"max_clients"`
}

type Status struct {
	Socket     string   `json:"socket"`
	User       string   `json:"user"`
	MaxClients int      `json:"max_clients"`
	Timeout    Duration `json:"timeout"`
	Write      Duration `json:"write"`
	Refresh    Duration `json:"refresh"`
	Online     Duration `json:"online"`
}

type DNS struct {
	Enabled    bool     `json:"enabled"`
	Port       uint16   `json:"port"`
	TTL        Duration `json:"ttl"`
	TCPClients int      `json:"tcp_clients"`
	TCPIdle    Duration `json:"tcp_idle"`
	Refresh    Duration `json:"refresh"`
	BusTimeout Duration `json:"bus_timeout"`
	Bus        string   `json:"bus"`
	Resolvers  string   `json:"resolver_dir"`
	Loopback   string   `json:"loopback"`
	Pause      Duration `json:"accept_pause"`
}

type Gateway struct {
	Enabled bool     `json:"enabled"`
	SNAT    bool     `json:"snat"`
	State   string   `json:"state"`
	Timeout Duration `json:"timeout"`
	Mark    uint32   `json:"bridge_mark"`
	Unread  int      `json:"pf_unread"`
}

type Routes struct {
	File     string   `json:"file"`
	Max      int      `json:"max"`
	Table    uint32   `json:"table"`
	Priority uint32   `json:"priority"`
	Pid      string   `json:"pid"`
	Lock     string   `json:"lock"`
	State    string   `json:"state"`
	LockWait Duration `json:"lock_wait"`
	Kernel   Duration `json:"kernel_timeout"`
	Settle   Duration `json:"settle"`
}

type Exit struct {
	Resolvers []string `json:"resolvers"`
	Port      uint16   `json:"resolver_port"`
	Inflight  int      `json:"dns_inflight"`
	Timeout   Duration `json:"dns_timeout"`
}

type Pool struct {
	Receiver      bool     `json:"receiver"`
	MaxMembers    int      `json:"max_members"`
	CookieRotate  Duration `json:"cookie_rotate"`
	CookieRate    float64  `json:"cookies_per_second"`
	IntroduceRate float64  `json:"introductions_per_second"`
	Idle          Duration `json:"idle"`
	Queue         int      `json:"queue"`
	QueueShare    int      `json:"queue_per_source"`
	Buckets       int      `json:"buckets"`
	SourceFloor   float64  `json:"source_floor"`
	Deny          int      `json:"deny"`
}

type Member struct {
	Retry       Duration `json:"retry"`
	RetryMax    Duration `json:"retry_max"`
	Timeout     Duration `json:"timeout"`
	Reintroduce Duration `json:"reintroduce"`
	Stall       Duration `json:"stall"`
	Directory   Duration `json:"directory"`
	Leave       Duration `json:"leave_timeout"`
	Parallel    int      `json:"parallel"`
}

type Privsep struct {
	Timeout Duration `json:"timeout"`
}

type Config struct {
	Dir       string    `json:"dir"`
	User      string    `json:"user"`
	Genesis   string    `json:"genesis"`
	Anchors   []Anchor  `json:"anchors"`
	Light     Light     `json:"light"`
	Freshness Freshness `json:"freshness"`
	Filter    Filter    `json:"filter"`
	Loop      Loop      `json:"loop"`
	Tunnel    Tunnel    `json:"tunnel"`
	Endpoints Endpoints `json:"endpoints"`
	Control   Control   `json:"control"`
	Status    Status    `json:"status"`
	DNS       DNS       `json:"dns"`
	Privsep   Privsep   `json:"privsep"`
	Gateway   Gateway   `json:"gateway"`
	Routes    Routes    `json:"routes"`
	Exit      Exit      `json:"exit"`
	Pool      Pool      `json:"pool"`
	Member    Member    `json:"member"`
}

func Default() Config {
	return Config{
		Light: Light{TrustPeriod: Duration(30 * 24 * time.Hour), ClockDrift: Duration(60 * time.Second), Timeout: Duration(5 * time.Second),
			HeadTimeout: Duration(2 * time.Second), MaxAnswer: 64 << 20, MaxStatus: 64 << 10, Snapshot: true, MaxSnapshot: 64 << 20, SnapshotFor: Duration(time.Minute), RetryPause: Duration(time.Second), RetryMax: Duration(30 * time.Second), BesideRounds: 4, StrandedPause: Duration(5 * time.Minute), StrandedPauseMax: Duration(4 * time.Hour)},
		Freshness: Freshness{TTL: Duration(5 * time.Minute), Slack: Duration(40 * time.Second), Timeout: Duration(5 * time.Second),
			Lag: Duration(fresh.DefaultLag * time.Second), Window: Duration(24 * time.Hour), PPM: 100, LogEvery: Duration(time.Minute)},
		Filter: Filter{Capacity: 1 << 16, PerPeer: 1 << 12, IdleTCP: Duration(2 * time.Hour), IdleTCPClosed: Duration(2 * time.Minute), IdleUDP: Duration(3 * time.Minute),
			IdleICMP: Duration(30 * time.Second), Frags: 1024, FragPeer: 64, FragIdle: Duration(5 * time.Second)},
		Loop:   Loop{Tick: Duration(time.Second), Sweep: Duration(10 * time.Second), Step: Duration(5 * time.Second)},
		Tunnel: Tunnel{Interface: defaultInterface, MTU: 1280, ListenPort: 51820, Keepalive: Duration(25 * time.Second), Retry: Duration(500 * time.Millisecond), Buffer: 7 << 20, Endpoints: 1024},
		Endpoints: Endpoints{Interval: Duration(time.Minute), Gap: Duration(1500 * time.Millisecond), PublishGap: Duration(10 * time.Second), Timeout: Duration(5 * time.Second), Probe: Duration(time.Second), Switch: Duration(10 * time.Second), Session: Duration(200 * time.Second), Direct: Duration(time.Minute), Keepalive: Duration(20 * time.Second), Settle: Duration(500 * time.Millisecond), PingWindow: Duration(2 * time.Minute), PongRate: 50, Discover: true, MaxAnswer: 1 << 20, MaxTargets: 256, ReflexHold: 2,
			Skip: []string{"lo", "docker", "br-", "veth", "virbr", "vmnet", "vboxnet", "utun", "tun", "tap", "wg", "tailscale", "zt", "ipsec", "ppp", "awdl", "llw", "anpi", "bridge", "gif", "stf"}},
		Control: Control{MaxClients: 16},
		Status:  Status{Socket: RunDir + "writ-agent/status.sock", MaxClients: 4, Timeout: Duration(2 * time.Second), Write: Duration(200 * time.Millisecond), Refresh: Duration(time.Second), Online: Duration(3 * time.Minute)},
		DNS: DNS{Enabled: true, Port: 53, TTL: Duration(5 * time.Second), TCPClients: 16, TCPIdle: Duration(10 * time.Second), Refresh: Duration(30 * time.Second),
			BusTimeout: Duration(2 * time.Second), Bus: "/run/dbus/system_bus_socket", Resolvers: "/etc/resolver", Loopback: "127.0.0.1:54", Pause: Duration(10 * time.Millisecond)},
		Privsep: Privsep{Timeout: Duration(5 * time.Second)},
		Gateway: Gateway{SNAT: true, State: defaultRun + "writ-agent.forwarding", Timeout: Duration(5 * time.Second), Mark: 0x2000, Unread: 3},
		Routes:  Routes{File: "/etc/writ/routes.json", Max: 256, Table: 0x7772, Priority: 5100, Pid: defaultRun + "writ-agent.pid", Lock: defaultRun + "writ-agent.lock", State: defaultRun + "writ-agent.routes", LockWait: Duration(10 * time.Second), Kernel: Duration(2 * time.Second), Settle: Duration(2 * time.Second)},
		Exit:    Exit{Port: 53, Inflight: 256, Timeout: Duration(3 * time.Second)},
		Pool: Pool{Receiver: true, MaxMembers: 64, CookieRotate: Duration(2 * time.Minute), CookieRate: 50, IntroduceRate: 20, Idle: Duration(5 * time.Minute), Queue: 16,
			QueueShare: 4, Buckets: 256, SourceFloor: 1, Deny: 1024},
		Member: Member{Retry: Duration(time.Second), RetryMax: Duration(30 * time.Second), Timeout: Duration(3 * time.Second), Reintroduce: Duration(10 * time.Minute),
			Stall: Duration(4 * time.Minute), Directory: Duration(30 * time.Second), Leave: Duration(2 * time.Second), Parallel: 8},
	}
}

func Load(path string) (Config, error) {
	c := Default()
	if err := load(path, &c); err != nil {
		return c, err
	}
	return c, c.Validate()
}

func LoadMember(path string, trustHeight uint64, trustHash [32]byte) (Config, error) {
	c := Default()
	if err := load(path, &c); err != nil {
		return c, err
	}
	if trustHeight > math.MaxInt64 {
		return c, ErrInvalid
	}
	c.Light.TrustHeight, c.Light.TrustHash = int64(trustHeight), hex.EncodeToString(trustHash[:])
	return c, c.ValidateMember()
}

func (c *Config) ValidateMember() error {
	if err := c.Validate(); err != nil {
		return err
	}
	if c.Tunnel.Keepalive < Duration(time.Second) || c.Tunnel.Keepalive > Duration(time.Minute) || c.Member.Stall < Duration(180*time.Second)+c.Tunnel.Keepalive {
		return ErrInvalid
	}
	return nil
}

func load(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return ErrInvalid
	}
	return nil
}

func pos(ds ...Duration) bool {
	for _, d := range ds {
		if d <= 0 {
			return false
		}
	}
	return true
}

func validChain(dir, gen string, anchors []Anchor, l *Light, f *Freshness, lp *Loop) error {
	_, err := l.Hash()
	switch {
	case !filepath.IsAbs(dir), !filepath.IsAbs(gen), len(anchors) < 1, l.TrustHeight < 1, err != nil, l.MaxAnswer < 1, l.MaxStatus < 1, l.MaxSnapshot < 1, l.MaxSnapshot > 1<<30, l.SnapshotFor <= 0,
		!pos(l.TrustPeriod, l.ClockDrift, l.Timeout, l.HeadTimeout), l.HeadTimeout > l.Timeout, !TrustWithinTenure(l.TrustPeriod), !pos(f.TTL, f.Slack, f.Timeout, f.LogEvery),
		f.TTL%Duration(time.Second) != 0, f.Slack%Duration(time.Second) != 0, f.Rule(l.TrustPeriod).Validate() != nil, f.Slack < f.Lag+f.Answered(),
		f.Lag%Duration(time.Second) != 0, !f.LagWithinProtocol(), f.Window%Duration(time.Second) != 0, f.LogEvery%Duration(time.Second) != 0, l.ClockDrift < f.DriftFloor(),
		!pos(lp.Tick, lp.Sweep, lp.Step), l.RetryPause <= 0, l.RetryMax < l.RetryPause, l.RetryMax > Duration(time.Hour), l.BesideRounds < 1, l.BesideRounds > 8, l.StrandedPause < MinStrandedPause, l.StrandedPause > Duration(time.Hour), l.StrandedPauseMax < l.StrandedPause, l.StrandedPauseMax > Duration(24*time.Hour):
		return ErrInvalid
	}
	for _, a := range anchors {
		if _, ok := bundle.AnchorAddress(a.URL); !ok {
			return ErrInvalid
		}
		if a.Key != nil {
			if _, err := anchortls.Pinned([]genesis.Key{*a.Key}); err != nil {
				return ErrInvalid
			}
		}
	}
	return nil
}

func TrustWithinTenure(d Duration) bool {
	return time.Duration(d) <= time.Duration(authz.AnchorTenure)*time.Second
}

func (c *Config) Validate() error {
	if err := validChain(c.Dir, c.Genesis, c.Anchors, &c.Light, &c.Freshness, &c.Loop); err != nil {
		return err
	}
	switch {
	case c.Filter.Capacity < 64, c.Filter.Capacity&(c.Filter.Capacity-1) != 0, c.Filter.PerPeer > c.Filter.Capacity, c.Filter.PerPeer < 1, !pos(c.Filter.IdleTCP, c.Filter.IdleTCPClosed, c.Filter.IdleUDP, c.Filter.IdleICMP, c.Filter.FragIdle),
		c.Filter.Frags < 4, c.Filter.Frags&(c.Filter.Frags-1) != 0, c.Filter.FragPeer < 1, c.Filter.FragPeer > c.Filter.Frags,
		!pos(c.Endpoints.Interval, c.Endpoints.Gap, c.Endpoints.PublishGap, c.Endpoints.Timeout, c.Endpoints.Probe, c.Endpoints.Direct, c.Endpoints.Keepalive, c.Endpoints.PingWindow, c.Endpoints.Settle), c.Endpoints.PongRate <= 0, c.Endpoints.Switch < Duration(8*time.Second), c.Endpoints.Session < Duration(190*time.Second), c.Endpoints.MaxAnswer < 1, c.Endpoints.MaxTargets < 1, c.Endpoints.ReflexHold < 0, c.Endpoints.ReflexHold > 8,
		c.Tunnel.Interface == "", c.Tunnel.MTU < 1280, c.Tunnel.MTU > 65535, c.Tunnel.Keepalive < 0, c.Tunnel.Keepalive > Duration(65535*time.Second), c.Tunnel.Keepalive%Duration(time.Second) != 0, c.Tunnel.Retry <= 0, c.Tunnel.Retry >= Duration(5*time.Second), c.Tunnel.Buffer < 1<<16, c.Tunnel.Endpoints < 64, !filepath.IsAbs(c.Control.Socket), c.Control.MaxClients < 1,
		c.DNS.Port == 0, c.DNS.TTL < Duration(time.Second), c.DNS.TTL > Duration(time.Hour), c.DNS.TTL%Duration(time.Second) != 0, c.DNS.TCPClients < 1, !pos(c.DNS.TCPIdle, c.DNS.Refresh, c.DNS.BusTimeout, c.DNS.Pause),
		!filepath.IsAbs(c.DNS.Bus), !filepath.IsAbs(c.DNS.Resolvers), c.Privsep.Timeout <= c.DNS.BusTimeout, !c.Gateway.valid(runtime.GOOS), !pos(c.Gateway.Timeout), c.Gateway.Mark == 0, c.Gateway.Mark&(c.Gateway.Mark-1) != 0, c.Gateway.Unread < 1,
		!filepath.IsAbs(c.Routes.File), filepath.Clean(c.Routes.File) != c.Routes.File, c.Routes.Max < 1, c.Routes.Max > 4096, c.Routes.Table == 0, c.Routes.Table >= 253 && c.Routes.Table <= 255,
		c.Routes.Priority < 4, c.Routes.Priority >= 32766, c.Exit.Inflight < 1, c.Exit.Port == 0, !pos(c.Exit.Timeout), len(c.Exit.Resolvers) > 8, !strings.HasPrefix(c.Routes.Pid, RunDir), filepath.Clean(c.Routes.Pid) != c.Routes.Pid, !strings.HasPrefix(c.Routes.Lock, RunDir), filepath.Clean(c.Routes.Lock) != c.Routes.Lock,
		!strings.HasPrefix(c.Routes.State, RunDir), filepath.Clean(c.Routes.State) != c.Routes.State, !pos(c.Routes.LockWait), !pos(c.Routes.Kernel), c.Routes.Kernel >= c.Privsep.Timeout, !pos(c.Routes.Settle),
		!c.Pool.valid(), !c.Member.valid(), !c.Status.valid():
		return ErrInvalid
	}
	if _, err := c.Advertised(); err != nil {
		return err
	}
	if _, err := c.Reflectors(); err != nil {
		return err
	}
	if _, err := c.Relays(); err != nil {
		return err
	}
	if _, err := c.ExitResolvers(); err != nil {
		return err
	}
	if _, err := c.DNS.LoopbackAddr(); err != nil {
		return err
	}
	return nil
}

func (g *Gateway) valid(goos string) bool {
	if !strings.HasPrefix(g.State, RunDir) || filepath.Clean(g.State) != g.State {
		return false
	}
	switch goos {
	case "linux":
		return true
	case "darwin":
		return !g.Enabled || g.SNAT
	}
	return !g.Enabled
}

func (s *Status) valid() bool {
	return s.Socket == "" || filepath.Clean(s.Socket) == s.Socket && filepath.Dir(filepath.Dir(s.Socket)) == filepath.Clean(RunDir) && s.MaxClients >= 1 && s.MaxClients <= 64 && s.Timeout > 0 && s.Write > 0 && s.Write <= s.Timeout && s.Refresh > 0 && s.Online >= Duration(time.Second) && s.Online%Duration(time.Second) == 0
}

func (p *Pool) valid() bool {
	return p.MaxMembers >= 1 && p.MaxMembers <= 4096 && p.CookieRotate >= Duration(10*time.Second) && p.CookieRotate <= Duration(time.Hour) &&
		p.CookieRate >= 1 && p.IntroduceRate >= 1 && p.Idle >= Duration(3*time.Minute) && p.Queue >= 1 && p.Queue <= 1024 &&
		p.QueueShare >= 1 && p.QueueShare <= p.Queue && p.Buckets >= 1 && p.Buckets <= 65536 && p.SourceFloor > 0 && p.SourceFloor <= p.CookieRate &&
		p.SourceFloor <= p.IntroduceRate && p.Deny >= p.MaxMembers && p.Deny <= 1<<20
}

func (m *Member) valid() bool {
	return m.Retry > 0 && m.RetryMax >= m.Retry && m.Timeout > 0 && m.Reintroduce >= Duration(10*time.Second) && m.Reintroduce >= m.Timeout &&
		m.Stall >= Duration(180*time.Second) && m.Directory >= Duration(time.Second) && m.Leave > 0 && m.Parallel >= 1 && m.Parallel <= 256
}

func (c *Config) ExitResolvers() ([]netip.Addr, error) {
	out := make([]netip.Addr, 0, len(c.Exit.Resolvers))
	for _, s := range c.Exit.Resolvers {
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" || a.Is4In6() || !a.IsGlobalUnicast() && !a.IsPrivate() || params.CarrierGrade.Contains(a) {
			return nil, ErrInvalid
		}
		out = append(out, a)
	}
	return out, nil
}

func (d *DNS) LoopbackAddr() (netip.AddrPort, error) {
	a, err := netip.ParseAddrPort(d.Loopback)
	if err != nil || a.Addr().Zone() != "" || a.Addr().Is4In6() || !a.Addr().IsLoopback() || a.Port() == 0 || a.Port() >= 1024 {
		return netip.AddrPort{}, ErrInvalid
	}
	return a, nil
}

func (c *Config) Reflectors() ([]netip.AddrPort, error) {
	return c.addrs(func(a *Anchor) string { return a.Reflect })
}

func (c *Config) Relays() ([]netip.AddrPort, error) {
	return c.addrs(func(a *Anchor) string { return a.Relay })
}

func (c *Config) addrs(field func(*Anchor) string) ([]netip.AddrPort, error) {
	var out []netip.AddrPort
	for i := range c.Anchors {
		s := field(&c.Anchors[i])
		if s == "" {
			continue
		}
		a, err := netip.ParseAddrPort(s)
		if err != nil || !endpoint.Valid(a) || params.CarrierGrade.Contains(a.Addr().Unmap()) {
			return nil, ErrInvalid
		}
		out = append(out, a)
	}
	return out, nil
}

func (c *Config) Advertised() ([]netip.AddrPort, error) {
	out := make([]netip.AddrPort, 0, len(c.Endpoints.Advertise))
	for _, s := range c.Endpoints.Advertise {
		a, err := netip.ParseAddrPort(s)
		if err != nil || a.Port() == 0 {
			return nil, ErrInvalid
		}
		out = append(out, netip.AddrPortFrom(a.Addr().Unmap(), a.Port()))
	}
	return out, nil
}

func (l *Light) Hash() ([]byte, error) {
	b, err := hex.DecodeString(l.TrustHash)
	if err != nil || len(b) != 32 {
		return nil, ErrInvalid
	}
	return b, nil
}

func (c *Config) Keys() string { return filepath.Join(c.Dir, "agent.key") }
func (c *Config) Seq() string  { return filepath.Join(c.Dir, "endpoint.seq") }

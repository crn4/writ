package mobile

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/crn4/writ/agent/config"
)

const SettingsFile = "settings.json"

var ErrSettings = errors.New("mobile: invalid settings")

type Settings struct {
	Freshness        config.Freshness `json:"freshness"`
	Filter           config.Filter    `json:"filter"`
	Loop             config.Loop      `json:"loop"`
	TrustPeriod      config.Duration  `json:"trust_period"`
	ClockDrift       config.Duration  `json:"clock_drift"`
	Blocks           config.Duration  `json:"blocks_timeout"`
	Check            config.Duration  `json:"header_check_timeout"`
	Witness          config.Duration  `json:"witness_timeout"`
	MaxAnswer        int64            `json:"max_answer"`
	MaxHeader        int              `json:"max_response_header"`
	MTU              int              `json:"mtu"`
	Retry            config.Duration  `json:"handshake_retry"`
	RoundRetry       config.Duration  `json:"round_retry"`
	DNSTTL           config.Duration  `json:"dns_ttl"`
	MemoryLimit      int64            `json:"memory_limit"`
	Procs            int              `json:"procs"`
	LogLines         int              `json:"log_lines"`
	RelayEvery       config.Duration  `json:"relay_register"`
	RelayWait        config.Duration  `json:"relay_timeout"`
	RelaySwitch      int              `json:"relay_switch"`
	RoutesMax        int              `json:"routes_max"`
	ReloadWait       config.Duration  `json:"reload_timeout"`
	DNSWait          config.Duration  `json:"dns_gateway_wait"`
	DNSInflight      int              `json:"dns_inflight"`
	DNSSystemWait    config.Duration  `json:"dns_system_wait"`
	DNSSystemMax     int              `json:"dns_system_max"`
	Online           config.Duration  `json:"online"`
	ServerCheck      config.Duration  `json:"server_check"`
	ServerSwitch     config.Duration  `json:"server_switch"`
	ServerSession    config.Duration  `json:"server_session"`
	ServerLookup     config.Duration  `json:"server_lookup"`
	EndpointLoopback bool             `json:"endpoint_loopback"`
	Snapshot         bool             `json:"snapshot"`
	MaxSnapshot      int64            `json:"max_snapshot"`
	SnapshotFor      config.Duration  `json:"snapshot_timeout"`
	RelayPort        uint16           `json:"relay_port"`
}

func DefaultSettings() Settings {
	d := config.Default()
	f := d.Filter
	f.Capacity, f.PerPeer = 1<<12, 1<<10
	return Settings{Freshness: d.Freshness, Filter: f, Loop: d.Loop, TrustPeriod: d.Light.TrustPeriod, ClockDrift: d.Light.ClockDrift, Blocks: d.Light.Timeout,
		Check: config.Duration(30 * time.Second), MaxAnswer: 5 << 20, MaxHeader: 16 << 10, MTU: 1280, Retry: d.Tunnel.Retry, RoundRetry: config.Duration(time.Second), DNSTTL: d.DNS.TTL,
		MemoryLimit: 30 << 20, Procs: 2, LogLines: 64, RelayEvery: config.Duration(80 * time.Second), RelayWait: config.Duration(5 * time.Second), RelaySwitch: 3, Witness: config.Duration(2 * time.Second), RoutesMax: 16, ReloadWait: config.Duration(2 * time.Second),
		DNSWait: config.Duration(3 * time.Second), DNSInflight: 32, DNSSystemWait: config.Duration(3 * time.Second), DNSSystemMax: 4, Online: d.Status.Online,
		ServerCheck: config.Duration(2 * time.Second), ServerSwitch: d.Endpoints.Switch, ServerSession: d.Endpoints.Session, ServerLookup: config.Duration(10 * time.Minute),
		Snapshot: true, MaxSnapshot: 4 << 20, SnapshotFor: config.Duration(30 * time.Second)}
}

func loadSettings(path string) (Settings, error) {
	s := DefaultSettings()
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&s); err != nil {
		return s, fmt.Errorf("%w: %v", ErrSettings, err)
	}
	if _, err := d.Token(); err != io.EOF {
		return s, ErrSettings
	}
	return s, s.Validate()
}

func (s *Settings) Validate() error {
	if s.ServerCheck < config.Duration(100*time.Millisecond) || s.ServerSwitch < config.Duration(8*time.Second) || s.ServerSwitch < s.ServerCheck || s.ServerSession < config.Duration(190*time.Second) || s.ServerLookup < config.Duration(2*time.Minute) || s.ServerLookup < s.RoundRetry {
		return ErrSettings
	}
	if s.Online < config.Duration(time.Second) || s.Online%config.Duration(time.Second) != 0 || s.DNSInflight < 1 || s.DNSInflight > 1024 || s.DNSSystemMax < 1 || s.DNSSystemMax > 16 {
		return ErrSettings
	}
	positive := []config.Duration{s.DNSWait, s.DNSSystemWait, s.Freshness.Timeout, s.Freshness.LogEvery, s.Loop.Tick, s.Loop.Sweep, s.Loop.Step, s.TrustPeriod, s.ClockDrift, s.Blocks, s.Check, s.Retry, s.RoundRetry, s.RelayEvery, s.RelayWait, s.Witness,
		s.Filter.IdleTCP, s.Filter.IdleTCPClosed, s.Filter.IdleUDP, s.Filter.IdleICMP, s.Filter.FragIdle}
	for _, d := range positive {
		if d <= 0 {
			return ErrSettings
		}
	}
	whole := func(ds ...config.Duration) bool {
		for _, d := range ds {
			if d%config.Duration(time.Second) != 0 {
				return false
			}
		}
		return true
	}
	if s.Freshness.Rule(s.TrustPeriod).Validate() != nil || !config.TrustWithinTenure(s.TrustPeriod) || s.Freshness.Slack < s.Freshness.Lag+s.Freshness.Answered() || !s.Freshness.LagWithinProtocol() || s.ClockDrift < s.Freshness.DriftFloor() ||
		!whole(s.Freshness.TTL, s.Freshness.Slack, s.Freshness.Lag, s.Freshness.Window, s.Freshness.LogEvery) || s.DNSTTL < config.Duration(time.Second) || s.MaxAnswer < 64<<10 || s.MaxAnswer > 64<<20 ||
		s.MaxHeader < 1<<10 || s.MaxHeader > 1<<20 || s.MTU < 1280 || s.MTU > 9000 || s.MemoryLimit < 0 || s.Procs < 0 || s.LogLines < 1 || s.LogLines > 1024 || s.RelaySwitch < 2 || s.RoutesMax < 1 || s.RoutesMax > 256 || s.ReloadWait <= 0 || s.RelayEvery < config.Duration(time.Second) || s.RelayWait >= s.RelayEvery ||
		s.Filter.Capacity < 1 || s.Filter.PerPeer < 1 || s.Filter.Frags < 1 || s.Filter.FragPeer < 1 || s.MaxSnapshot < 1 || s.MaxSnapshot > 256<<20 || s.SnapshotFor <= 0 || s.Procs > 64 {
		return ErrSettings
	}
	return nil
}

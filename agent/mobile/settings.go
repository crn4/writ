package mobile

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"time"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/fresh"
)

const SettingsFile = "settings.json"

var ErrSettings = errors.New("mobile: invalid settings")

type Settings struct {
	Freshness   config.Freshness `json:"freshness"`
	Filter      config.Filter    `json:"filter"`
	Loop        config.Loop      `json:"loop"`
	TrustPeriod config.Duration  `json:"trust_period"`
	ClockDrift  config.Duration  `json:"clock_drift"`
	Blocks      config.Duration  `json:"blocks_timeout"`
	Check       config.Duration  `json:"header_check_timeout"`
	MaxAnswer   int64            `json:"max_answer"`
	MaxHeader   int              `json:"max_response_header"`
	MTU         int              `json:"mtu"`
	Retry       config.Duration  `json:"handshake_retry"`
	RoundRetry  config.Duration  `json:"round_retry"`
	DNSTTL      config.Duration  `json:"dns_ttl"`
	MemoryLimit int64            `json:"memory_limit"`
	Procs       int              `json:"procs"`
	LogLines    int              `json:"log_lines"`
	RelayEvery  config.Duration  `json:"relay_register"`
	RelayWait   config.Duration  `json:"relay_timeout"`
	RoutesMax   int              `json:"routes_max"`
	ReloadWait  config.Duration  `json:"reload_timeout"`
	DNSWait     config.Duration  `json:"dns_gateway_wait"`
	DNSTimeout  config.Duration  `json:"dns_fallback_timeout"`
	DNSFallback []string         `json:"dns_fallback"`
	DNSInflight int              `json:"dns_inflight"`
	Online      config.Duration  `json:"online"`
}

func DefaultSettings() Settings {
	d := config.Default()
	f := d.Filter
	f.Capacity, f.PerPeer = 1<<12, 1<<10
	return Settings{Freshness: d.Freshness, Filter: f, Loop: d.Loop, TrustPeriod: d.Light.TrustPeriod, ClockDrift: d.Light.ClockDrift, Blocks: d.Light.Timeout,
		Check: config.Duration(30 * time.Second), MaxAnswer: 5 << 20, MaxHeader: 16 << 10, MTU: 1280, Retry: d.Tunnel.Retry, RoundRetry: config.Duration(time.Second), DNSTTL: d.DNS.TTL,
		MemoryLimit: 30 << 20, Procs: 2, LogLines: 64, RelayEvery: config.Duration(80 * time.Second), RelayWait: config.Duration(5 * time.Second), RoutesMax: 16, ReloadWait: config.Duration(2 * time.Second),
		DNSWait: config.Duration(time.Second), DNSTimeout: config.Duration(2 * time.Second), DNSFallback: []string{"1.1.1.1", "9.9.9.9"}, DNSInflight: 32, Online: d.Status.Online}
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
		return s, ErrSettings
	}
	if _, err := d.Token(); err != io.EOF {
		return s, ErrSettings
	}
	return s, s.Validate()
}

func (s *Settings) fresh() fresh.Params {
	return fresh.Params{TTL: uint64(time.Duration(s.Freshness.TTL) / time.Second), Slack: uint64(time.Duration(s.Freshness.Slack) / time.Second)}
}

func (s *Settings) Validate() error {
	if s.Online < config.Duration(time.Second) || s.Online%config.Duration(time.Second) != 0 || len(s.DNSFallback) > 4 || s.DNSInflight < 1 || s.DNSInflight > 1024 {
		return ErrSettings
	}
	for _, f := range s.DNSFallback {
		if _, err := parseResolver(f); err != nil {
			return ErrSettings
		}
	}
	positive := []config.Duration{s.DNSWait, s.DNSTimeout, s.Freshness.Timeout, s.Loop.Tick, s.Loop.Sweep, s.Loop.Step, s.TrustPeriod, s.ClockDrift, s.Blocks, s.Check, s.Retry, s.RoundRetry, s.RelayEvery, s.RelayWait,
		s.Filter.IdleTCP, s.Filter.IdleUDP, s.Filter.IdleICMP, s.Filter.FragIdle}
	for _, d := range positive {
		if d <= 0 {
			return ErrSettings
		}
	}
	if s.fresh().Validate() != nil || s.DNSTTL < config.Duration(time.Second) || s.MaxAnswer < 64<<10 || s.MaxAnswer > 64<<20 ||
		s.MaxHeader < 1<<10 || s.MaxHeader > 1<<20 || s.MTU < 1280 || s.MTU > 9000 || s.MemoryLimit < 0 || s.Procs < 0 || s.LogLines < 1 || s.LogLines > 1024 || s.RoutesMax < 1 || s.RoutesMax > 256 || s.ReloadWait <= 0 || s.RelayEvery < config.Duration(time.Second) || s.RelayWait >= s.RelayEvery ||
		s.Filter.Capacity < 1 || s.Filter.PerPeer < 1 || s.Filter.Frags < 1 || s.Filter.FragPeer < 1 {
		return ErrSettings
	}
	return nil
}

package config

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"time"
)

var ErrInvalid = errors.New("agent config: invalid value")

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
	RPC   string `json:"rpc"`
	Fresh string `json:"fresh"`
}

type Light struct {
	TrustHeight int64    `json:"trust_height"`
	TrustHash   string   `json:"trust_hash"`
	TrustPeriod Duration `json:"trust_period"`
	ClockDrift  Duration `json:"clock_drift"`
	BlockLag    Duration `json:"block_lag"`
	Timeout     Duration `json:"timeout"`
	MaxAnswer   int64    `json:"max_answer"`
	Stall       Duration `json:"stall"`
}

type Freshness struct {
	TTL     Duration `json:"ttl"`
	Slack   Duration `json:"slack"`
	Timeout Duration `json:"timeout"`
}

type Filter struct {
	Capacity int      `json:"capacity"`
	PerPeer  int      `json:"per_peer"`
	IdleTCP  Duration `json:"idle_tcp"`
	IdleUDP  Duration `json:"idle_udp"`
	IdleICMP Duration `json:"idle_icmp"`
}

type Loop struct {
	Tick  Duration `json:"tick"`
	Sweep Duration `json:"sweep"`
	Step  Duration `json:"step"`
}

type Tunnel struct {
	Interface  string            `json:"interface"`
	MTU        int               `json:"mtu"`
	ListenPort uint16            `json:"listen_port"`
	Endpoints  map[string]string `json:"endpoints"`
}

type Control struct {
	Socket     string   `json:"socket"`
	Allow      []uint32 `json:"allow"`
	MaxClients int      `json:"max_clients"`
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
	Control   Control   `json:"control"`
}

func Default() Config {
	return Config{
		Light: Light{TrustPeriod: Duration(7 * 24 * time.Hour), ClockDrift: Duration(10 * time.Second), BlockLag: Duration(10 * time.Second),
			Timeout: Duration(5 * time.Second), MaxAnswer: 64 << 20, Stall: Duration(time.Minute)},
		Freshness: Freshness{TTL: Duration(5 * time.Minute), Slack: Duration(30 * time.Second), Timeout: Duration(5 * time.Second)},
		Filter: Filter{Capacity: 1 << 16, PerPeer: 1 << 12, IdleTCP: Duration(2 * time.Hour), IdleUDP: Duration(3 * time.Minute),
			IdleICMP: Duration(30 * time.Second)},
		Loop:    Loop{Tick: Duration(time.Second), Sweep: Duration(10 * time.Second), Step: Duration(5 * time.Second)},
		Tunnel:  Tunnel{Interface: defaultInterface, MTU: 1280, ListenPort: 51820},
		Control: Control{MaxClients: 16},
	}
}

func Load(path string) (Config, error) {
	c := Default()
	b, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil {
		return c, err
	}
	if _, err := d.Token(); err != io.EOF {
		return c, ErrInvalid
	}
	return c, c.Validate()
}

func (c *Config) Validate() error {
	pos := func(ds ...Duration) bool {
		for _, d := range ds {
			if d <= 0 {
				return false
			}
		}
		return true
	}
	hash, err := hex.DecodeString(c.Light.TrustHash)
	switch {
	case !filepath.IsAbs(c.Dir), !filepath.IsAbs(c.Genesis), len(c.Anchors) < 2,
		c.Light.TrustHeight < 1, err != nil, len(hash) != 32, c.Light.MaxAnswer < 1,
		!pos(c.Light.TrustPeriod, c.Light.ClockDrift, c.Light.BlockLag, c.Light.Timeout, c.Light.Stall),
		!pos(c.Freshness.TTL, c.Freshness.Slack, c.Freshness.Timeout),
		c.Freshness.TTL%Duration(time.Second) != 0, c.Freshness.Slack%Duration(time.Second) != 0,
		c.Filter.Capacity < 1, c.Filter.PerPeer < 1, !pos(c.Filter.IdleTCP, c.Filter.IdleUDP, c.Filter.IdleICMP),
		!pos(c.Loop.Tick, c.Loop.Sweep, c.Loop.Step),
		c.Tunnel.Interface == "", c.Tunnel.MTU < 1280, !filepath.IsAbs(c.Control.Socket), c.Control.MaxClients < 1:
		return ErrInvalid
	}
	for _, a := range c.Anchors {
		if a.RPC == "" || a.Fresh == "" {
			return ErrInvalid
		}
	}
	for k, v := range c.Tunnel.Endpoints {
		if _, err := c.endpoint(k, v); err != nil {
			return ErrInvalid
		}
	}
	return nil
}

func (c *Config) endpoint(key, addr string) ([32]byte, error) {
	var k [32]byte
	b, err := hex.DecodeString(key)
	if err != nil || len(b) != 32 {
		return k, ErrInvalid
	}
	copy(k[:], b)
	ap, err := netip.ParseAddrPort(addr)
	if err != nil || ap.Port() == 0 {
		return k, ErrInvalid
	}
	return k, nil
}

func (c *Config) Endpoints() map[[32]byte]netip.AddrPort {
	out := make(map[[32]byte]netip.AddrPort, len(c.Tunnel.Endpoints))
	for k, v := range c.Tunnel.Endpoints {
		key, err := c.endpoint(k, v)
		if err != nil {
			continue
		}
		out[key] = netip.MustParseAddrPort(v)
	}
	return out
}

func (c *Config) TrustHash() []byte {
	b, _ := hex.DecodeString(c.Light.TrustHash)
	return b
}

func (c *Config) Ledger() string   { return filepath.Join(c.Dir, "ledger") }
func (c *Config) LightDir() string { return filepath.Join(c.Dir, "light") }
func (c *Config) Fresh() string    { return filepath.Join(c.Dir, "fresh") }
func (c *Config) Keys() string     { return filepath.Join(c.Dir, "agent.key") }

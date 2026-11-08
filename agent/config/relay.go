package config

import (
	"net/netip"
	"time"

	"github.com/crn4/writ/relay"
)

type RelayLimits struct {
	Listen       string   `json:"listen"`
	Epoch        Duration `json:"epoch"`
	Session      Duration `json:"session"`
	MaxPacket    int      `json:"max_packet"`
	NodeRate     float64  `json:"node_packets_per_second"`
	NodeBytes    float64  `json:"node_bytes_per_second"`
	HelloRate    float64  `json:"hellos_per_second"`
	RegisterRate float64  `json:"registrations_per_second"`
	Buckets      int      `json:"source_buckets"`
	SourceShare  float64  `json:"source_share"`
	SourceFloor  float64  `json:"source_floor_per_second"`
}

type Relay struct {
	Dir       string      `json:"dir"`
	Genesis   string      `json:"genesis"`
	Anchors   []Anchor    `json:"anchors"`
	Light     Light       `json:"light"`
	Freshness Freshness   `json:"freshness"`
	Loop      Loop        `json:"loop"`
	Relay     RelayLimits `json:"relay"`
}

func DefaultRelay() Relay {
	a := Default()
	return Relay{Light: a.Light, Freshness: a.Freshness, Loop: a.Loop,
		Relay: RelayLimits{Listen: "0.0.0.0:26662", Epoch: Duration(30 * time.Second), Session: Duration(3 * time.Minute), MaxPacket: 1500,
			NodeRate: 4000, NodeBytes: 4 << 20, HelloRate: 2000, RegisterRate: 500, Buckets: 4096, SourceShare: 1.0 / 16, SourceFloor: 1}}
}

func LoadRelay(path string) (Relay, error) {
	c := DefaultRelay()
	if err := load(path, &c); err != nil {
		return c, err
	}
	return c, c.Validate()
}

func (c *Relay) Validate() error {
	if err := validChain(c.Dir, c.Genesis, c.Anchors, &c.Light, &c.Freshness, &c.Loop); err != nil {
		return err
	}
	r := c.Relay
	if _, err := netip.ParseAddrPort(r.Listen); err != nil || !pos(r.Epoch, r.Session) || r.MaxPacket < relay.MaxHandshake || r.MaxPacket > 65535 ||
		r.NodeRate < 1 || r.NodeBytes < float64(r.MaxPacket) || r.HelloRate < 1 || r.RegisterRate < 1 || r.Buckets < 1 || r.Buckets > 1<<16 || !(r.SourceShare > 0 && r.SourceShare <= 1) ||
		r.RegisterRate*r.SourceShare < 1 ||
		!(r.SourceFloor > 0) || float64(r.Buckets)*r.SourceFloor > 4*r.HelloRate {
		return ErrInvalid
	}
	return nil
}

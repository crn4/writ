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
		Relay: RelayLimits{Listen: "0.0.0.0:26662", Epoch: Duration(30 * time.Second), Session: Duration(2 * time.Minute), MaxPacket: 1500,
			NodeRate: 4000, NodeBytes: 4 << 20, HelloRate: 2000, RegisterRate: 500}}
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
		r.NodeRate <= 0 || r.NodeBytes < float64(r.MaxPacket) || r.HelloRate <= 0 || r.RegisterRate <= 0 {
		return ErrInvalid
	}
	return nil
}

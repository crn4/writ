package tunnel

import (
	"cmp"
	"encoding/hex"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/filter"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

var (
	ErrUnsorted = errors.New("tunnel: peers not sorted by node")
	ErrPort     = errors.New("tunnel: no listen port")
)

type Swapper interface {
	Filter
	Swap(v *filter.View)
}

type Endpoints interface {
	Endpoint(key *[32]byte) (netip.AddrPort, bool)
}

type Config struct {
	PrivateKey [32]byte
	ListenPort uint16
}

type Tunnel struct {
	mu    sync.Mutex
	dev   *device.Device
	flt   Swapper
	ends  Endpoints
	peers []dataplane.Peer
}

func New(td tun.Device, bind conn.Bind, cfg Config, flt Swapper, ends Endpoints, log *device.Logger) (*Tunnel, error) {
	flt.Swap(nil)
	dev := device.NewDevice(&guard{Device: td, f: flt}, bind, log)
	set := "private_key=" + hex.EncodeToString(cfg.PrivateKey[:]) + "\nlisten_port=" + strconv.Itoa(int(cfg.ListenPort)) + "\n"
	if err := dev.IpcSet(set); err != nil {
		dev.Close()
		return nil, err
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, err
	}
	return &Tunnel{dev: dev, flt: flt, ends: ends}, nil
}

func (t *Tunnel) Apply(c *dataplane.Config, p filter.Policy) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !slices.IsSortedFunc(c.Peers, func(a, b dataplane.Peer) int { return cmp.Compare(a.Node, b.Node) }) {
		return t.fail(ErrUnsorted)
	}
	var add strings.Builder
	old, cur := t.peers, c.Peers
	for i, j := 0, 0; i < len(old) || j < len(cur); {
		switch {
		case j == len(cur) || i < len(old) && old[i].Node < cur[j].Node:
			t.dev.RemovePeer(device.NoisePublicKey(old[i].WireGuard))
			i++
		case i == len(old) || cur[j].Node < old[i].Node:
			t.peer(&add, &cur[j])
			j++
		default:
			if old[i] != cur[j] {
				t.dev.RemovePeer(device.NoisePublicKey(old[i].WireGuard))
				t.peer(&add, &cur[j])
			}
			i++
			j++
		}
	}
	addrs := [][16]byte{c.IPv6}
	if c.HasIPv4 {
		addrs = append(addrs, dataplane.Mapped(c.IPv4))
	}
	t.flt.Swap(&filter.View{Policy: p, Peers: c, Self: c.Self, Addrs: addrs})
	t.peers = c.Peers
	if add.Len() == 0 {
		return nil
	}
	if err := t.dev.IpcSet(add.String()); err != nil {
		return t.fail(err)
	}
	return nil
}

func (t *Tunnel) fail(err error) error {
	t.stale()
	return err
}

func (t *Tunnel) peer(b *strings.Builder, p *dataplane.Peer) {
	b.WriteString("public_key=")
	b.WriteString(hex.EncodeToString(p.WireGuard[:]))
	b.WriteString("\nreplace_allowed_ips=true\nallowed_ip=")
	b.WriteString(netip.AddrFrom16(p.IPv6).String())
	b.WriteString("/128\n")
	if p.HasIPv4 {
		b.WriteString("allowed_ip=")
		b.WriteString(netip.AddrFrom4(p.IPv4).String())
		b.WriteString("/32\n")
	}
	if e, ok := t.ends.Endpoint(&p.WireGuard); ok && e.IsValid() && e.Port() != 0 {
		b.WriteString("endpoint=")
		b.WriteString(e.String())
		b.WriteString("\n")
	}
}

func (t *Tunnel) SetEndpoint(key *[32]byte, a netip.AddrPort) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !slices.ContainsFunc(t.peers, func(p dataplane.Peer) bool { return p.WireGuard == *key }) {
		return nil
	}
	return t.dev.IpcSet("public_key=" + hex.EncodeToString(key[:]) + "\nupdate_only=true\nendpoint=" + a.String() + "\n")
}

func (t *Tunnel) Port() (uint16, error) {
	cfg, err := t.dev.IpcGet()
	if err != nil {
		return 0, err
	}
	for line := range strings.SplitSeq(cfg, "\n") {
		if v, ok := strings.CutPrefix(line, "listen_port="); ok {
			p, err := strconv.ParseUint(v, 10, 16)
			return uint16(p), err
		}
	}
	return 0, ErrPort
}

func (t *Tunnel) Stale() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.stale()
}

func (t *Tunnel) stale() {
	t.flt.Swap(nil)
	t.dev.RemoveAllPeers()
	t.peers = nil
}

func (t *Tunnel) Close() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.flt.Swap(nil)
	t.dev.Close()
}

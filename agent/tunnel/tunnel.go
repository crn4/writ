package tunnel

import (
	"bytes"
	"cmp"
	"encoding/hex"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/filter"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

var (
	ErrUnsorted = errors.New("tunnel: peers not sorted by node")
	ErrPort     = errors.New("tunnel: no listen port")
	ErrEndpoint = errors.New("tunnel: invalid endpoint")
)

type Swapper interface {
	Filter
	Swap(v *filter.View)
}

type Endpoints interface {
	Endpoint(key *[32]byte) (string, bool)
}

type Config struct {
	PrivateKey [32]byte
	ListenPort uint16
	Keepalive  uint16
	Retry      time.Duration
}

type Tunnel struct {
	mu        sync.Mutex
	dev       *device.Device
	flt       Swapper
	ends      Endpoints
	bind      conn.Bind
	peers     []dataplane.Peer
	known     []bool
	members   []dataplane.Member
	refused   []dataplane.Member
	set       func(string) error
	keepalive string
	retry     time.Duration
	retries   []retry
	rstats    []Stat
	timer     *time.Timer
	next      time.Time
	closed    bool
	fw        *filter.Forward
	view      *filter.View
	guard     *guard
}

type Stat struct {
	WireGuard [32]byte
	Endpoint  string
	Last      time.Time
	Tx        uint64
	Rx        uint64
}

type retry struct {
	key  [32]byte
	at   time.Time
	wait time.Duration
}

func New(td tun.Device, bind conn.Bind, cfg Config, flt Swapper, ends Endpoints, log *device.Logger) (*Tunnel, error) {
	flt.Swap(nil)
	g := &guard{Device: td, f: flt, back: make([][]byte, 1)}
	dev := device.NewDevice(g, bind, log)
	set := "private_key=" + hex.EncodeToString(cfg.PrivateKey[:]) + "\nlisten_port=" + strconv.Itoa(int(cfg.ListenPort)) + "\n"
	if err := dev.IpcSet(set); err != nil {
		dev.Close()
		return nil, err
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, err
	}
	t := &Tunnel{dev: dev, set: dev.IpcSet, guard: g, flt: flt, ends: ends, bind: bind, keepalive: "persistent_keepalive_interval=" + strconv.Itoa(int(cfg.Keepalive)) + "\n", retry: cfg.Retry}
	t.timer = time.AfterFunc(time.Hour, t.retryDue)
	t.timer.Stop()
	return t, nil
}

func (t *Tunnel) PrepareForward(fw *filter.Forward) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.fw = fw
}

func (t *Tunnel) SetForward(fw *filter.Forward) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.fw = fw
	if t.view != nil {
		v := *t.view
		v.Forward = fw
		t.view = &v
		t.flt.Swap(t.view)
	}
}

func (t *Tunnel) Apply(c *dataplane.Config, p filter.Policy) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !slices.IsSortedFunc(c.Peers, func(a, b dataplane.Peer) int { return cmp.Compare(a.Node, b.Node) }) ||
		!slices.IsSortedFunc(c.Members, func(a, b dataplane.Member) int { return byKey(&a, &b) }) {
		return t.fail(ErrUnsorted)
	}
	var add strings.Builder
	old, cur := t.peers, c.Peers
	known := make([]bool, len(cur))
	for i, j := 0, 0; i < len(old) || j < len(cur); {
		switch {
		case j == len(cur) || i < len(old) && old[i].Node < cur[j].Node:
			t.dev.RemovePeer(device.NoisePublicKey(old[i].WireGuard))
			i++
		case i == len(old) || cur[j].Node < old[i].Node:
			known[j] = t.peer(&add, &cur[j])
			j++
		default:
			known[j] = t.known[i]
			if !same(&old[i], &cur[j]) {
				t.dev.RemovePeer(device.NoisePublicKey(old[i].WireGuard))
				known[j] = t.peer(&add, &cur[j])
			}
			i++
			j++
		}
	}
	c = t.installMembers(c)
	addrs := [][16]byte{c.IPv6}
	if c.HasIPv4 {
		addrs = append(addrs, dataplane.Mapped(c.IPv4))
	}
	t.view = &filter.View{Policy: p, Peers: c, Self: c.Self, Addrs: addrs, Forward: t.fw}
	t.guard.own.Store(&own{v6: c.IPv6, v4: c.IPv4, has4: c.HasIPv4})
	t.flt.Swap(t.view)
	t.peers, t.known = c.Peers, known
	if add.Len() == 0 {
		return nil
	}
	if err := t.dev.IpcSet(add.String()); err != nil {
		return t.fail(err)
	}
	return nil
}

func byKey(a, b *dataplane.Member) int { return bytes.Compare(a.WireGuard[:], b.WireGuard[:]) }

func (t *Tunnel) installMembers(c *dataplane.Config) *dataplane.Config {
	t.refused = nil
	if len(c.Members) > 0 {
		c, t.refused = c.WithMembers(c.Members)
	}
	var put []*dataplane.Member
	old, cur := t.members, c.Members
	for i, j := 0, 0; i < len(old) || j < len(cur); {
		switch {
		case j == len(cur) || i < len(old) && byKey(&old[i], &cur[j]) < 0:
			t.drop(&old[i])
			i++
		case i == len(old) || byKey(&cur[j], &old[i]) < 0:
			put = append(put, &cur[j])
			j++
		default:
			if old[i].IPv6 != cur[j].IPv6 {
				t.drop(&old[i])
				put = append(put, &cur[j])
			}
			i++
			j++
		}
	}
	failed := len(t.refused)
	for _, m := range put {
		if t.set(member(m)) != nil {
			t.drop(m)
			t.refused = append(t.refused, *m)
		}
	}
	if len(t.refused) > failed {
		kept := slices.DeleteFunc(slices.Clone(cur), func(m dataplane.Member) bool {
			return slices.ContainsFunc(t.refused[failed:], func(r dataplane.Member) bool { return r.WireGuard == m.WireGuard })
		})
		c, _ = c.WithMembers(kept)
	}
	t.members = c.Members
	return c
}

func (t *Tunnel) drop(m *dataplane.Member) {
	t.dev.RemovePeer(device.NoisePublicKey(m.WireGuard))
}

func member(m *dataplane.Member) string {
	return "public_key=" + hex.EncodeToString(m.WireGuard[:]) + "\nreplace_allowed_ips=true\nallowed_ip=" + netip.AddrFrom16(m.IPv6).String() + "/128\n"
}

func (t *Tunnel) Refused() []dataplane.Member {
	t.mu.Lock()
	defer t.mu.Unlock()
	return slices.Clone(t.refused)
}

func (t *Tunnel) MemberStats(dst []Stat) ([]Stat, error) {
	t.mu.Lock()
	members := t.members
	t.mu.Unlock()
	n := len(dst)
	dst, err := t.Stats(dst)
	kept := dst[:n]
	for _, st := range dst[n:] {
		if _, ok := slices.BinarySearchFunc(members, st.WireGuard, func(m dataplane.Member, k [32]byte) int { return bytes.Compare(m.WireGuard[:], k[:]) }); ok {
			kept = append(kept, st)
		}
	}
	return kept, err
}

func same(a, b *dataplane.Peer) bool {
	return a.Node == b.Node && a.WireGuard == b.WireGuard && a.IPv6 == b.IPv6 && a.HasIPv4 == b.HasIPv4 && a.IPv4 == b.IPv4 && slices.Equal(a.Routes, b.Routes)
}

func (t *Tunnel) fail(err error) error {
	t.stale()
	return err
}

func (t *Tunnel) peer(b *strings.Builder, p *dataplane.Peer) bool {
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
	for _, r := range p.Routes {
		b.WriteString("allowed_ip=")
		b.WriteString(dataplane.NetPrefix(r).String())
		b.WriteString("\n")
	}
	if e, ok := t.ends.Endpoint(&p.WireGuard); ok && t.valid(e) {
		b.WriteString("endpoint=")
		b.WriteString(e)
		b.WriteString("\n")
		b.WriteString(t.keepalive)
		return true
	}
	return false
}

func (t *Tunnel) valid(e string) bool {
	_, err := t.bind.ParseEndpoint(e)
	return err == nil && !strings.ContainsAny(e, "\n=")
}

func (t *Tunnel) SetEndpoint(key *[32]byte, a string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.valid(a) {
		return ErrEndpoint
	}
	i := slices.IndexFunc(t.peers, func(p dataplane.Peer) bool { return p.WireGuard == *key })
	if i < 0 {
		return nil
	}
	first := !t.known[i]
	p := t.dev.LookupPeer(device.NoisePublicKey(*key))
	if first && p != nil {
		p.ExpireCurrentKeypairs()
	}
	if err := t.dev.IpcSet("public_key=" + hex.EncodeToString(key[:]) + "\nupdate_only=true\nendpoint=" + a + "\n" + t.keepalive); err != nil {
		return err
	}
	t.known[i] = true
	t.kick(key)
	if first {
		t.retryAfter(key)
	}
	time.AfterFunc(device.RekeyTimeout+100*time.Millisecond, func() { t.kick(key) })
	return nil
}

func (t *Tunnel) retryAfter(key *[32]byte) {
	if t.retry <= 0 {
		return
	}
	at := time.Now().Add(t.retry)
	t.retries = append(t.retries, retry{key: *key, at: at, wait: t.retry})
	t.arm(at)
}

func (t *Tunnel) arm(at time.Time) {
	if t.next.IsZero() || at.Before(t.next) {
		t.next = at
		t.timer.Reset(time.Until(at))
	}
}

func (t *Tunnel) retryDue() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.next = time.Time{}
	now := time.Now()
	if t.closed || !slices.ContainsFunc(t.retries, func(r retry) bool { return !now.Before(r.at) }) {
		t.rearm()
		return
	}
	var err error
	if t.rstats, err = t.Stats(t.rstats[:0]); err != nil {
		t.retries = t.retries[:0]
		return
	}
	slices.SortFunc(t.rstats, func(a, b Stat) int { return bytes.Compare(a.WireGuard[:], b.WireGuard[:]) })
	keep := t.retries[:0]
	for _, r := range t.retries {
		if now.Before(r.at) {
			keep = append(keep, r)
			continue
		}
		k, ok := slices.BinarySearchFunc(t.rstats, r.key, func(s Stat, key [32]byte) int { return bytes.Compare(s.WireGuard[:], key[:]) })
		p := t.dev.LookupPeer(device.NoisePublicKey(r.key))
		if !ok || p == nil || t.rstats[k].Endpoint == "" || t.rstats[k].Rx != 0 {
			continue
		}
		p.ExpireCurrentKeypairs()
		t.kick(&r.key)
		if r.wait*2 < device.RekeyTimeout {
			keep = append(keep, retry{key: r.key, at: now.Add(2 * r.wait), wait: 2 * r.wait})
		}
	}
	t.retries = keep
	t.rearm()
}

func (t *Tunnel) rearm() {
	if t.closed {
		return
	}
	for _, r := range t.retries {
		t.arm(r.at)
	}
}

func (t *Tunnel) kick(key *[32]byte) {
	if p := t.dev.LookupPeer(device.NoisePublicKey(*key)); p != nil {
		p.SendHandshakeInitiation(false)
	}
}

func (t *Tunnel) Stats(dst []Stat) ([]Stat, error) {
	cfg, err := t.dev.IpcGet()
	if err != nil {
		return dst, err
	}
	var sec int64
	for line := range strings.SplitSeq(cfg, "\n") {
		k, v, _ := strings.Cut(line, "=")
		switch k {
		case "public_key":
			var st Stat
			if _, err := hex.Decode(st.WireGuard[:], []byte(v)); err != nil {
				return dst, err
			}
			dst = append(dst, st)
		case "endpoint":
			if len(dst) > 0 {
				dst[len(dst)-1].Endpoint = v
			}
		case "last_handshake_time_sec":
			sec, _ = strconv.ParseInt(v, 10, 64)
		case "tx_bytes":
			if len(dst) > 0 {
				dst[len(dst)-1].Tx, _ = strconv.ParseUint(v, 10, 64)
			}
		case "rx_bytes":
			if len(dst) > 0 {
				dst[len(dst)-1].Rx, _ = strconv.ParseUint(v, 10, 64)
			}
		case "last_handshake_time_nsec":
			if n, _ := strconv.ParseInt(v, 10, 64); len(dst) > 0 && (sec != 0 || n != 0) {
				dst[len(dst)-1].Last = time.Unix(sec, n)
			}
		}
	}
	return dst, nil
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

func (t *Tunnel) Rebind() error { return t.dev.BindUpdate() }

func (t *Tunnel) Stale() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.stale()
}

func (t *Tunnel) stale() {
	t.flt.Swap(nil)
	t.dev.RemoveAllPeers()
	t.peers, t.known, t.members, t.view, t.retries = nil, nil, nil, nil, t.retries[:0]
}

func (t *Tunnel) Close() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.closed = true
	t.timer.Stop()
	t.flt.Swap(nil)
	t.dev.Close()
}

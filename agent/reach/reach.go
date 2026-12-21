package reach

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/crn4/writ/endpoint"
	"github.com/crn4/writ/internal/osfile"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/relay"
	"github.com/crn4/writ/sig"
)

var (
	ErrNoHead   = errors.New("reach: no trusted head yet")
	ErrSeq      = errors.New("reach: the sequence file is damaged")
	ErrTooLarge = errors.New("reach: the answer is larger than allowed")
	ErrNoAnswer = errors.New("reach: no anchor answered the query")
)

type Policy struct {
	Discover  bool
	Skip      []string
	Own       string
	Advertise []netip.AddrPort
	Loopback  bool
	Public    bool
	Network   params.ULA
}

func (p *Policy) Usable(a netip.AddrPort) bool {
	ip := a.Addr()
	if !endpoint.Valid(a) || ip.IsLoopback() && !p.Loopback || params.CarrierGrade.Contains(ip) || p.Public && ip.IsPrivate() {
		return false
	}
	return !ip.Is6() || [6]byte(ip.AsSlice()[:6]) != p.Network
}

type Interface struct {
	Name  string
	Up    bool
	Addrs []netip.Addr
}

func Interfaces() ([]Interface, error) {
	ifcs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]Interface, 0, len(ifcs))
	for _, ifc := range ifcs {
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		i := Interface{Name: ifc.Name, Up: ifc.Flags&net.FlagUp != 0}
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(n.IP); ok {
					i.Addrs = append(i.Addrs, ip.Unmap())
				}
			}
		}
		out = append(out, i)
	}
	return out, nil
}

type Local struct {
	Reflexive  netip.AddrPort
	Interfaces []Interface
}

func (p *Policy) Candidates(port uint16, l *Local) []netip.AddrPort {
	var out []netip.AddrPort
	add := func(a netip.AddrPort) {
		if len(out) < endpoint.MaxAddrs && p.Usable(a) && !contains(out, a) {
			out = append(out, a)
		}
	}
	for _, a := range p.Advertise {
		add(a)
	}
	if l.Reflexive.IsValid() {
		add(l.Reflexive)
	}
	if !p.Discover {
		return out
	}
	for _, ifc := range p.Relevant(l.Interfaces) {
		for _, ip := range ifc.Addrs {
			add(netip.AddrPortFrom(ip, port))
		}
	}
	return out
}

func (p *Policy) Relevant(ifcs []Interface) []Interface {
	out := make([]Interface, 0, len(ifcs))
	for _, ifc := range ifcs {
		if ifc.Up && ifc.Name != p.Own && !skipped(ifc.Name, p.Skip) {
			out = append(out, ifc)
		}
	}
	return out
}

func contains(s []netip.AddrPort, a netip.AddrPort) bool {
	for _, b := range s {
		if a == b {
			return true
		}
	}
	return false
}

func skipped(name string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

type Book struct {
	m atomic.Pointer[map[[32]byte]string]
}

func (b *Book) Endpoint(key *[32]byte) (string, bool) {
	m := b.m.Load()
	if m == nil {
		return "", false
	}
	a, ok := (*m)[*key]
	return a, ok
}

type Seq struct {
	path string
	next uint64
}

func OpenSeq(path string) (*Seq, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return &Seq{path: path}, nil
	}
	if err != nil {
		return nil, err
	}
	v, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	if err != nil {
		return nil, ErrSeq
	}
	return &Seq{path: path, next: v}, nil
}

func (s *Seq) Next() (uint64, error) {
	s.next++
	if err := osfile.WriteAtomic(s.path, []byte(strconv.FormatUint(s.next, 10)), 0o600); err != nil {
		return 0, err
	}
	return s.next, nil
}

type Anchor interface {
	Publish(ctx context.Context, record []byte) error
	Query(ctx context.Context, query []byte) ([]byte, error)
}

type HTTP struct {
	url       string
	client    *http.Client
	maxAnswer int64
}

func NewHTTP(url string, client *http.Client, maxAnswer int64) *HTTP {
	return &HTTP{url: url, client: client, maxAnswer: maxAnswer}
}

func (h *HTTP) post(ctx context.Context, path string, body []byte) ([]byte, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, h.url+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	r.Header.Set("Content-Type", "application/cbor")
	res, err := h.client.Do(r)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, errors.New("reach: " + res.Status)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, h.maxAnswer+1))
	if err == nil && int64(len(b)) > h.maxAnswer {
		return nil, ErrTooLarge
	}
	return b, err
}

func (h *HTTP) Publish(ctx context.Context, record []byte) error {
	_, err := h.post(ctx, "/endpoint", record)
	return err
}

func (h *HTTP) Query(ctx context.Context, query []byte) ([]byte, error) {
	return h.post(ctx, "/endpoints", query)
}

type Peer struct {
	ID        op.KeyID
	Key       sig.PublicKey
	WireGuard [32]byte
	Known     netip.AddrPort
}

type Snapshot struct {
	Self   op.PubKey
	Height uint64
	Hash   [32]byte
	Port   uint16
	Peers  []Peer
}

type seen struct {
	seq    uint64
	addrs  [endpoint.MaxAddrs + 1]netip.AddrPort
	n      int
	cur    int
	tx     uint64
	sent   time.Time
	moves  int
	parked time.Time
	trying time.Time
	set    time.Time
	last   time.Time
	seen   time.Time
	tick   time.Time
	roamed bool
	probe  bool
}

func (s *seen) addr() netip.AddrPort {
	if s.cur < s.n {
		return s.addrs[s.cur]
	}
	return netip.AddrPort{}
}

func (w *Worker) target(s *seen, id *op.KeyID) string {
	if s.cur < s.n {
		return s.addrs[s.cur].String()
	}
	return relay.Target(w.relays[s.cur-s.n], id)
}

func (w *Worker) targets(s *seen) int { return s.n + len(w.relays) }

type Target struct {
	WireGuard [32]byte
	Addr      string
}

type Stat struct {
	WireGuard [32]byte
	Last      time.Time
	Tx        uint64
	Relayed   bool
}

type Config struct {
	ChainID    []byte
	Key        *sig.PrivateKey
	Policy     Policy
	Timeout    time.Duration
	MaxTargets int
	Switch     time.Duration
	Session    time.Duration
	Hold       time.Duration
	PublishGap time.Duration
	Now        func() time.Time
	Anchors    []Anchor
	Relays     []netip.AddrPort
	Seq        *Seq
	Book       *Book
	Set        func(targets []Target, live []time.Time) error
	Routable   func(netip.AddrPort) bool
	Log        *slog.Logger
}

type Worker struct {
	cfg     Config
	best    map[op.KeyID]seen
	routes  map[netip.AddrPort]bool
	cursor  int
	anchors atomic.Pointer[[]Anchor]
	next    atomic.Pointer[[]netip.AddrPort]
	taken   *[]netip.AddrPort
	relays  []netip.AddrPort
	out     []Target
	ids     []op.KeyID
	live    []time.Time
	took    struct {
		addrs []netip.AddrPort
		at    time.Time
	}
	again time.Time
}

func New(cfg Config) *Worker {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	w := &Worker{cfg: cfg, best: map[op.KeyID]seen{}, routes: map[netip.AddrPort]bool{}}
	w.SetAnchors(cfg.Anchors)
	w.SetRelays(cfg.Relays)
	w.sync(cfg.Now())
	return w
}

func (w *Worker) SetAnchors(anchors []Anchor) {
	a := slices.Clone(anchors)
	w.anchors.Store(&a)
}

func (w *Worker) SetRelays(relays []netip.AddrPort) {
	r := slices.Clone(relays)
	w.next.Store(&r)
}

func (w *Worker) sync(now time.Time) bool {
	p := w.next.Load()
	if p == w.taken {
		return false
	}
	moved := false
	old := w.relays
	w.taken, w.relays = p, *p
	for id, b := range w.best {
		if b.cur < b.n {
			continue
		}
		if j := slices.Index(w.relays, old[b.cur-b.n]); j >= 0 {
			b.cur = b.n + j
			w.best[id] = b
			continue
		}
		switch {
		case len(w.relays) > 0:
			b.cur = b.n
		case b.n > 0:
			b.cur = 0
		default:
			delete(w.best, id)
			moved = true
			continue
		}
		b.trying, b.set, b.moves, b.parked = time.Time{}, now, 0, time.Time{}
		w.best[id] = b
		moved = true
	}
	return moved
}

func (w *Worker) Round(ctx context.Context, snap *Snapshot, l *Local) error {
	w.again = time.Time{}
	if snap.Height == 0 {
		return ErrNoHead
	}
	if w.sync(w.cfg.Now()) {
		w.place(snap, false)
	}
	clear(w.routes)
	var errs []error
	if cands := w.cfg.Policy.Candidates(snap.Port, l); len(cands) > 0 {
		errs = append(errs, w.publish(ctx, snap, cands))
	}
	if len(snap.Peers) > 0 {
		errs = append(errs, w.query(ctx, snap))
	}
	w.apply(snap)
	return errors.Join(errs...)
}

func (w *Worker) query(ctx context.Context, snap *Snapshot) error {
	n := min(len(snap.Peers), max(w.cfg.MaxTargets, 1))
	q := endpoint.Query{Node: snap.Self, Height: snap.Height, HeaderHash: snap.Hash, Targets: make([]op.KeyID, n)}
	for i := range n {
		q.Targets[i] = snap.Peers[(w.cursor+i)%len(snap.Peers)].ID
	}
	w.cursor = (w.cursor + n) % len(snap.Peers)
	if err := q.Sign(w.cfg.Key, w.cfg.ChainID, rand.Reader); err != nil {
		return err
	}
	b := q.Append(nil)
	ctx, cancel := context.WithTimeout(ctx, w.cfg.Timeout)
	defer cancel()
	answered := false
	for _, a := range w.each(ctx, func(ctx context.Context, an Anchor) ([]byte, error) { return an.Query(ctx, b) }) {
		if a == nil {
			continue
		}
		rs, err := endpoint.DecodeAnswer(a, len(q.Targets))
		if err != nil {
			w.cfg.Log.Debug("anchor endpoints", "err", err)
			continue
		}
		answered = true
		for i := range rs {
			w.consider(snap, &rs[i])
		}
	}
	if !answered {
		return ErrNoAnswer
	}
	return nil
}

func (w *Worker) publish(ctx context.Context, snap *Snapshot, cands []netip.AddrPort) error {
	seq, err := w.cfg.Seq.Next()
	if err != nil {
		return err
	}
	r := endpoint.Record{Node: snap.Self, Seq: seq, Height: snap.Height, HeaderHash: snap.Hash}
	if err := r.SetAddrs(cands); err != nil {
		return err
	}
	if err := r.Sign(w.cfg.Key, w.cfg.ChainID, rand.Reader); err != nil {
		return err
	}
	b := r.Append(nil)
	ctx, cancel := context.WithTimeout(ctx, w.cfg.Timeout)
	defer cancel()
	answers := w.each(ctx, func(ctx context.Context, a Anchor) ([]byte, error) { return []byte{}, a.Publish(ctx, b) })
	now := w.cfg.Now()
	switch {
	case slices.ContainsFunc(answers, func(a []byte) bool { return a != nil }):
		w.took.addrs, w.took.at = append(w.took.addrs[:0], cands...), now
	case !slices.Equal(cands, w.took.addrs):
		w.again = w.took.at.Add(w.cfg.PublishGap)
	}
	return nil
}

func (w *Worker) Republish() time.Duration {
	return max(w.again.Sub(w.cfg.Now()), 0)
}

func (w *Worker) each(ctx context.Context, f func(context.Context, Anchor) ([]byte, error)) [][]byte {
	anchors := *w.anchors.Load()
	out := make([][]byte, len(anchors))
	var wg sync.WaitGroup
	for i, a := range anchors {
		wg.Add(1)
		go func() {
			defer wg.Done()
			b, err := f(ctx, a)
			if err != nil {
				w.cfg.Log.Debug("anchor endpoints", "anchor", i, "err", err)
				return
			}
			out[i] = b
		}()
	}
	wg.Wait()
	return out
}

func (w *Worker) consider(snap *Snapshot, r *endpoint.Record) {
	id := r.Node.ID()
	for i := range snap.Peers {
		p := &snap.Peers[i]
		if p.ID != id {
			continue
		}
		b, ok := w.best[id]
		if ok && r.Seq <= b.seq || !r.Verify(&p.Key, w.cfg.ChainID, nil) {
			return
		}
		s := seen{seq: r.Seq, set: w.cfg.Now(), tx: b.tx, sent: b.sent, last: b.last, seen: b.seen, tick: b.tick}
		found := false
		add := func(a netip.AddrPort) {
			if ok && b.cur < b.n && a == b.addr() {
				s.cur, s.trying, s.set, found = s.n, b.trying, b.set, true
			}
			s.addrs[s.n] = a
			s.n++
		}
		if p.Known.IsValid() {
			add(p.Known)
		}
		for _, a := range r.Addrs() {
			if w.cfg.Policy.Usable(a) && a != p.Known {
				add(a)
			}
		}
		if ok && b.cur >= b.n {
			s.cur, s.trying, s.set = s.n+b.cur-b.n, b.trying, b.set
		}
		if ok && b.roamed && !found && len(w.relays) > 0 {
			s.cur, s.trying, s.set = s.n, b.trying, b.set
		}
		if !ok && p.Known.IsValid() {
			s.set = time.Time{}
		}
		s.roamed = b.roamed && s.cur < s.n
		kept := ok && slices.Equal(s.addrs[:s.n], b.addrs[:b.n])
		if kept {
			s.moves, s.parked = b.moves, b.parked
		} else if ok && !b.parked.IsZero() {
			s.trying = time.Time{}
		}
		s.probe = b.probe || !kept && s.cur >= s.n && s.n > 0
		if w.targets(&s) == 0 {
			return
		}
		w.best[id] = s
		return
	}
}

func (w *Worker) apply(snap *Snapshot) { w.place(snap, true) }

func (w *Worker) place(snap *Snapshot, stubs bool) {
	m := make(map[[32]byte]string, len(snap.Peers))
	keep := make(map[op.KeyID]seen, len(snap.Peers))
	for i := range snap.Peers {
		p := &snap.Peers[i]
		b, ok := w.best[p.ID]
		if !ok && stubs && (p.Known.IsValid() || len(w.relays) > 0) {
			b, ok = seen{set: w.cfg.Now()}, true
			if p.Known.IsValid() {
				b.addrs[0], b.n, b.set = p.Known, 1, time.Time{}
			}
		}
		if ok {
			keep[p.ID] = b
			m[p.WireGuard] = w.target(&b, &p.ID)
		}
	}
	w.best = keep
	old := w.cfg.Book.m.Swap(&m)
	w.out, w.ids = w.out[:0], w.ids[:0]
	for i := range snap.Peers {
		p := &snap.Peers[i]
		if a, ok := m[p.WireGuard]; ok && (old == nil || (*old)[p.WireGuard] != a) {
			w.out = append(w.out, Target{WireGuard: p.WireGuard, Addr: a})
			w.ids = append(w.ids, p.ID)
		}
	}
	if len(w.out) == 0 {
		return
	}
	w.live = append(w.live[:0], make([]time.Time, len(w.out))...)
	if err := w.cfg.Set(w.out, w.live); err != nil {
		w.cfg.Log.Warn("peer endpoint", "err", err)
	}
	now := w.cfg.Now()
	for j, last := range w.live {
		if b, ok := w.best[w.ids[j]]; ok && !last.IsZero() {
			at := now.Add(last.Sub(now))
			if at.After(now) {
				at = now
			}
			b.seen, b.last = at, last
			if at.Before(b.set) {
				b.set = at
			}
			w.best[w.ids[j]] = b
		}
	}
}

func (w *Worker) Relevant(ifcs []Interface) []Interface { return w.cfg.Policy.Relevant(ifcs) }

func (w *Worker) Rotate(snap *Snapshot, stats []Stat) {
	now := w.cfg.Now()
	changed := w.sync(now)
	for i := range snap.Peers {
		p := &snap.Peers[i]
		b, ok := w.best[p.ID]
		st := stat(stats, &p.WireGuard)
		if !ok || st == nil {
			continue
		}
		sent := st.Tx > b.tx
		b.tx, b.roamed = st.Tx, st.Relayed && b.cur < b.n
		if !st.Last.Equal(b.last) {
			if b.tick.After(b.set) || !st.Last.Before(b.set) {
				b.seen = now
			}
			b.last = st.Last
			if st.Last.IsZero() {
				b.seen = time.Time{}
			}
		}
		if !b.parked.IsZero() && now.Sub(b.parked) >= w.cfg.Hold {
			b.moves, b.parked, b.trying = 0, time.Time{}, time.Time{}
		}
		switch {
		case !b.seen.Before(b.set) && now.Sub(b.seen) < w.cfg.Session:
			b.trying, b.moves, b.parked = time.Time{}, 0, time.Time{}
		case !w.routable(&b, b.cur):
			changed = w.advance(&b, now) || changed
		case !sent:
		case b.trying.IsZero() || now.Sub(b.sent) > 2*w.cfg.Switch:
			b.trying = now
		case now.Sub(b.trying) >= w.dead():
			changed = w.advance(&b, now) || changed
		}
		if sent {
			b.sent = now
		}
		b.tick = now
		w.best[p.ID] = b
	}
	if changed {
		w.apply(snap)
	}
}

func (w *Worker) advance(b *seen, now time.Time) bool {
	t := w.targets(b)
	if !b.parked.IsZero() {
		return false
	}
	for k := 1; k < t; k++ {
		if i := (b.cur + k) % t; w.routable(b, i) {
			b.cur, b.trying, b.set = i, now, now
			if b.moves++; w.cfg.Hold > 0 && b.moves >= t {
				b.parked = now
			}
			return true
		}
	}
	return false
}

func (w *Worker) dead() time.Duration { return w.cfg.Switch - w.cfg.Switch/5 }

func (w *Worker) Unpark() {
	for id, b := range w.best {
		b.moves, b.parked, b.trying = 0, time.Time{}, time.Time{}
		w.best[id] = b
	}
}

func (w *Worker) routable(b *seen, i int) bool {
	if w.cfg.Routable == nil {
		return true
	}
	var a netip.AddrPort
	if i < b.n {
		a = b.addrs[i]
	} else {
		a = w.relays[i-b.n]
	}
	r, ok := w.routes[a]
	if !ok {
		r = w.cfg.Routable(a)
		w.routes[a] = r
	}
	return r
}

func stat(stats []Stat, key *[32]byte) *Stat {
	for i := range stats {
		if stats[i].WireGuard == *key {
			return &stats[i]
		}
	}
	return nil
}

type Retry struct {
	ID    op.KeyID
	Addrs []netip.AddrPort
}

func (w *Worker) Learned(snap *Snapshot) []Retry {
	var out []Retry
	for i := range snap.Peers {
		p := &snap.Peers[i]
		b, ok := w.best[p.ID]
		if !ok || !b.probe {
			continue
		}
		b.probe = false
		w.best[p.ID] = b
		if b.cur >= b.n && b.n > 0 {
			out = append(out, Retry{ID: p.ID, Addrs: b.addrs[:b.n:b.n]})
		}
	}
	return out
}

func (w *Worker) Relayed(snap *Snapshot) []Retry {
	if w.sync(w.cfg.Now()) {
		w.apply(snap)
	}
	var out []Retry
	for i := range snap.Peers {
		p := &snap.Peers[i]
		if b, ok := w.best[p.ID]; ok && (b.cur >= b.n || b.roamed) && b.n > 0 {
			out = append(out, Retry{ID: p.ID, Addrs: b.addrs[:b.n:b.n]})
		}
	}
	return out
}

func (w *Worker) Direct(snap *Snapshot, id op.KeyID, a netip.AddrPort) {
	if w.sync(w.cfg.Now()) {
		w.apply(snap)
	}
	b, ok := w.best[id]
	if !ok || b.cur < b.n && !b.roamed {
		return
	}
	for i := range b.n {
		if b.addrs[i] != a {
			continue
		}
		same := b.cur == i
		b.cur, b.trying, b.set, b.roamed = i, time.Time{}, w.cfg.Now(), false
		w.best[id] = b
		w.apply(snap)
		if same {
			for j := range snap.Peers {
				if p := &snap.Peers[j]; p.ID == id {
					if err := w.cfg.Set([]Target{{WireGuard: p.WireGuard, Addr: a.String()}}, nil); err != nil {
						w.cfg.Log.Warn("peer endpoint", "err", err)
					}
				}
			}
		}
		return
	}
}

func (h *HTTP) MemberQuery(ctx context.Context, query []byte) ([]byte, error) {
	return h.post(ctx, "/member-endpoints", query)
}

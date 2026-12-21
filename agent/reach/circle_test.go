package reach

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/crn4/writ/endpoint"
	"github.com/crn4/writ/relay"
)

const handshakeRetry = 5*time.Second + 334*time.Millisecond + 500*time.Millisecond

func TestCircleStep(t *testing.T) {
	for _, tc := range []struct {
		name   string
		sw     time.Duration
		addrs  int
		late   int
		by     time.Duration
		ticks  int
		phase  time.Duration
		movers []int
	}{
		{name: "two addresses", sw: 10 * time.Second, addrs: 2, ticks: 6, movers: []int{2, 3}},
		{name: "three addresses at the least switch", sw: 8 * time.Second, addrs: 3, ticks: 6, movers: []int{2, 3, 4}},
		{name: "set just before a tick", sw: 10 * time.Second, addrs: 3, ticks: 6, phase: -9900 * time.Millisecond, movers: []int{2, 3, 4}},
		{name: "a late tick before the first step", sw: 10 * time.Second, addrs: 3, late: 2, by: 7 * time.Second, ticks: 7, movers: []int{2, 4, 5}},
		{name: "a late tick right after a step", sw: 10 * time.Second, addrs: 3, late: 3, by: 7 * time.Second, ticks: 7, movers: []int{2, 3, 5}},
		{name: "a tick five seconds late", sw: 10 * time.Second, addrs: 3, late: 3, by: 5 * time.Second, ticks: 7, movers: []int{2, 3, 5}},
		{name: "a tick late at the least switch", sw: 8 * time.Second, addrs: 3, late: 3, by: 4500 * time.Millisecond, ticks: 6, movers: []int{2, 3, 5}},
	} {
		for _, check := range []bool{false, true} {
			circleStep(t, tc.name, tc.sw, tc.addrs, tc.late, tc.by, tc.ticks, tc.phase, tc.movers, check)
		}
	}
}

func circleStep(t *testing.T, name string, sw time.Duration, naddrs, late int, by time.Duration, ticks int, phase time.Duration, movers []int, check bool) {
	t.Run(fmt.Sprintf("%s, check a second after a step %v", name, check), func(t *testing.T) {
		self, peer := newNode(t, 1), newNode(t, 2)
		seq, err := OpenSeq(filepath.Join(t.TempDir(), "seq"))
		if err != nil {
			t.Fatal(err)
		}
		addrs := make([]string, naddrs)
		for i := range addrs {
			addrs[i] = fmt.Sprintf("203.0.113.%d:51820", i+1)
		}
		r1 := ap("192.0.2.1:26662")
		start := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
		at := start
		book := &Book{}
		w := New(Config{ChainID: chain, Key: &self.key, Timeout: time.Second, MaxTargets: 16, Switch: sw, Session: 200 * time.Second,
			Now: func() time.Time { return at }, Anchors: []Anchor{&fakeAnchor{answer: []*endpoint.Record{peer.record(t, 1, chain, addrs...)}}},
			Relays: []netip.AddrPort{r1}, Seq: seq, Book: book, Set: (&sets{got: map[[32]byte][]string{}}).set,
			Log: slog.New(slog.DiscardHandler), Policy: Policy{Network: network}})
		pp := peer.peer(t)
		snap := &Snapshot{Self: self.pub, Height: 5, Hash: [32]byte{5}, Port: 51820, Peers: []Peer{pp}}
		if err := w.Round(context.Background(), snap, &Local{}); err != nil {
			t.Fatal(err)
		}
		targets := append(slices.Clone(addrs), relay.Target(r1, &pp.ID))
		cur := func() int {
			e, _ := book.Endpoint(&peer.wg)
			return slices.Index(targets, e)
		}
		if cur() != 0 {
			t.Fatalf("a new pair with a record starts on target %d", cur())
		}
		var tx uint64
		rotate := func() {
			tx += 148
			w.Rotate(snap, []Stat{{WireGuard: peer.wg, Tx: tx}})
		}
		var moved []int
		since := start
		for i := 1; i <= ticks; i++ {
			jitter := 50 * time.Millisecond
			if i%2 == 1 {
				jitter = -jitter
			}
			at = start.Add(phase + time.Duration(i)*sw + jitter)
			if i == late {
				at = at.Add(by)
			}
			before := cur()
			rotate()
			if cur() == before {
				continue
			}
			if cur() != (before+1)%len(targets) {
				t.Fatalf("tick %d moved from target %d to %d", i, before, cur())
			}
			if d := at.Sub(since); d < handshakeRetry {
				t.Fatalf("tick %d left a target after %v, below a handshake retry and its answer", i, d)
			}
			moved = append(moved, i)
			since = at
			if check {
				at = at.Add(time.Second)
				rotate()
				if cur() != (before+1)%len(targets) {
					t.Fatalf("a check a second after the step at tick %d moved the pair again", i)
				}
			}
			if cur() == len(targets)-1 {
				break
			}
		}
		if !slices.Equal(moved, movers) {
			t.Fatalf("steps at ticks %v, want %v", moved, movers)
		}
	})
}

type placement struct {
	t     *testing.T
	w     *Worker
	an    *fakeAnchor
	book  *Book
	snap  *Snapshot
	nodes []*node
	at    time.Time
	r1    netip.AddrPort
	sets  *sets
}

func newPlacement(t *testing.T, peers int) *placement {
	self := newNode(t, 1)
	seq, err := OpenSeq(filepath.Join(t.TempDir(), "seq"))
	if err != nil {
		t.Fatal(err)
	}
	p := &placement{t: t, an: &fakeAnchor{}, book: &Book{}, at: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), r1: ap("192.0.2.1:26662"),
		sets: &sets{got: map[[32]byte][]string{}, held: map[[32]byte]time.Time{}}}
	p.w = New(Config{ChainID: chain, Key: &self.key, Timeout: time.Second, MaxTargets: 16, Switch: 10 * time.Second, Session: 200 * time.Second,
		Now: func() time.Time { return p.at }, Anchors: []Anchor{p.an}, Relays: []netip.AddrPort{p.r1}, Seq: seq, Book: p.book,
		Set: p.sets.set, Log: slog.New(slog.DiscardHandler), Policy: Policy{Network: network}})
	p.snap = &Snapshot{Self: self.pub, Height: 5, Hash: [32]byte{5}, Port: 51820}
	for i := range peers {
		n := newNode(t, byte(2+i))
		p.nodes = append(p.nodes, n)
		p.snap.Peers = append(p.snap.Peers, n.peer(t))
	}
	return p
}

func (p *placement) round(records ...*endpoint.Record) {
	p.t.Helper()
	p.an.answer = records
	if err := p.w.Round(context.Background(), p.snap, &Local{}); err != nil {
		p.t.Fatal(err)
	}
}

func (p *placement) endpoint(i int) string {
	e, _ := p.book.Endpoint(&p.nodes[i].wg)
	return e
}

func (p *placement) relayOf(i int, via netip.AddrPort) string {
	return relay.Target(via, &p.snap.Peers[i].ID)
}

func (p *placement) probes() int {
	return len(p.w.Learned(p.snap))
}

func TestNewPairWithARecordStartsOnItsFirstAddress(t *testing.T) {
	for _, change := range []bool{false, true} {
		t.Run(fmt.Sprintf("relays changed %v", change), func(t *testing.T) {
			p := newPlacement(t, 2)
			p.round()
			if got, want := p.endpoint(0), p.relayOf(0, p.r1); got != want {
				t.Fatalf("a pair without a record is on %q, want %q", got, want)
			}
			p.snap.Peers = p.snap.Peers[:1]
			p.round()
			p.snap.Peers = append(p.snap.Peers, p.nodes[1].peer(t))
			via := p.r1
			if change {
				via = ap("192.0.2.2:26662")
				p.w.SetRelays([]netip.AddrPort{via})
			}
			var during string
			p.an.onQuery = func() { during = p.endpoint(0) }
			p.at = p.at.Add(time.Second)
			p.round(p.nodes[1].record(t, 1, chain, "203.0.113.5:51820", "203.0.113.6:51820"))
			if want := p.relayOf(0, via); during != want || p.endpoint(0) != want {
				t.Fatalf("the old pair is on %q during the query and %q after, want %q", during, p.endpoint(0), want)
			}
			if got := p.endpoint(1); got != "203.0.113.5:51820" {
				t.Fatalf("a new pair with a record is on %q, want its first address", got)
			}
			if n := p.probes(); n != 0 {
				t.Fatalf("a new pair with a record asks for %d direct probes", n)
			}
		})
	}
}

func TestNewPairWithoutARecordWaitsOnTheNewRelay(t *testing.T) {
	p := newPlacement(t, 2)
	p.snap.Peers = p.snap.Peers[:1]
	p.round()
	r2 := ap("192.0.2.2:26662")
	p.w.SetRelays([]netip.AddrPort{r2})
	p.snap.Peers = append(p.snap.Peers, p.nodes[1].peer(t))
	p.round()
	if got, want := p.endpoint(1), p.relayOf(1, r2); got != want {
		t.Fatalf("a new pair without a record is on %q, want %q", got, want)
	}
}

func TestRoamedPairStaysOnTheRelayForARecordWithoutItsAddress(t *testing.T) {
	for _, tc := range []struct {
		name   string
		addrs  []string
		relays bool
		want   func(p *placement) string
		probes int
		listed bool
		stays  bool
	}{
		{name: "address gone", addrs: []string{"203.0.113.8:51820", "203.0.113.9:51820"}, relays: true,
			want: func(p *placement) string { return p.relayOf(0, p.r1) }, probes: 1, listed: true, stays: true},
		{name: "address kept", addrs: []string{"203.0.113.8:51820", "203.0.113.5:51820"}, relays: true,
			want: func(*placement) string { return "203.0.113.5:51820" }, listed: true, stays: true},
		{name: "address gone without relays", addrs: []string{"203.0.113.8:51820", "203.0.113.9:51820"},
			want: func(*placement) string { return "203.0.113.8:51820" }, listed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newPlacement(t, 1)
			if !tc.relays {
				p.w.SetRelays(nil)
			}
			p.round(p.nodes[0].record(t, 1, chain, "203.0.113.5:51820"))
			if got := p.endpoint(0); got != "203.0.113.5:51820" {
				t.Fatalf("endpoint %q", got)
			}
			p.at = p.at.Add(time.Second)
			last := p.at
			p.at = p.at.Add(time.Second)
			p.w.Rotate(p.snap, []Stat{{WireGuard: p.nodes[0].wg, Last: last, Tx: 148, Relayed: true}})
			if n := len(p.w.Relayed(p.snap)); n != 1 {
				t.Fatalf("a roamed pair is listed %d times as relayed", n)
			}
			p.at = p.at.Add(time.Second)
			p.round(p.nodes[0].record(t, 2, chain, tc.addrs...))
			if got, want := p.endpoint(0), tc.want(p); got != want {
				t.Fatalf("endpoint %q, want %q", got, want)
			}
			if n := p.probes(); n != tc.probes {
				t.Fatalf("%d direct probes, want %d", n, tc.probes)
			}
			if n := p.probes(); n != 0 {
				t.Fatalf("the direct probe is asked for again: %d", n)
			}
			if listed := len(p.w.Relayed(p.snap)) == 1; listed != tc.listed {
				t.Fatalf("listed as relayed %v", listed)
			}
			if !tc.stays {
				return
			}
			for i := range 15 {
				p.at = p.at.Add(10 * time.Second)
				e := p.endpoint(0)
				p.w.Rotate(p.snap, []Stat{{WireGuard: p.nodes[0].wg, Last: last, Tx: uint64(296 + 148*i), Relayed: tc.relays}})
				if p.endpoint(0) != e {
					t.Fatalf("a pair with a live session moved from %q to %q at tick %d", e, p.endpoint(0), i)
				}
			}
		})
	}
}

func TestDirectPairKeepsItsPathOnAnEqualRecord(t *testing.T) {
	p := newPlacement(t, 1)
	p.round(p.nodes[0].record(t, 1, chain, "203.0.113.5:51820", "203.0.113.6:51820"))
	p.round(p.nodes[0].record(t, 2, chain, "203.0.113.5:51820", "203.0.113.6:51820"))
	if got := p.endpoint(0); got != "203.0.113.5:51820" {
		t.Fatalf("endpoint %q", got)
	}
	if n := p.probes(); n != 0 {
		t.Fatalf("%d direct probes for a direct pair", n)
	}
}

func TestPairThePeerReachedFirstStaysWhileItsSessionLives(t *testing.T) {
	for _, tc := range []struct {
		name   string
		record bool
		age    time.Duration
		ends   int
		zone   bool
	}{
		{name: "a record, left by the tunnel a second after its handshake", record: true, age: time.Second, ends: 19},
		{name: "a relay placeholder, left by the tunnel a second after its handshake", age: time.Second, ends: 19},
		{name: "a record, left by the tunnel 150 s after its handshake", record: true, age: 150 * time.Second, ends: 4},
		{name: "a relay placeholder, left by the tunnel 150 s after its handshake", age: 150 * time.Second, ends: 4},
		{name: "a record, left by the tunnel with a handshake an hour ahead of the clock", record: true, age: -time.Hour, ends: 19},
		{name: "a record, left by the tunnel 150 s after its handshake, its statistics in another zone", record: true, age: 150 * time.Second, ends: 4, zone: true},
		{name: "a record, set by the tunnel", record: true},
		{name: "a relay placeholder, set by the tunnel"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newPlacement(t, 1)
			p.w.SetRelays([]netip.AddrPort{p.r1, ap("192.0.2.2:26662")})
			last := p.at.Add(-cmp.Or(tc.age, time.Second))
			held := tc.age != 0
			if held {
				p.sets.held[p.nodes[0].wg] = last
			}
			if tc.record {
				p.round(p.nodes[0].record(t, 1, chain, "10.5.0.2:51820", "203.0.113.5:51820"))
			} else {
				p.round()
			}
			first := p.endpoint(0)
			calls := len(p.sets.got[p.nodes[0].wg])
			if tc.zone {
				last = last.In(time.FixedZone("UTC+1", 3600))
			}
			moved := -1
			for i := range 25 {
				p.at = p.at.Add(10 * time.Second)
				p.w.Rotate(p.snap, []Stat{{WireGuard: p.nodes[0].wg, Last: last, Tx: uint64(148 * (i + 1))}})
				if moved < 0 && p.endpoint(0) != first {
					moved = i
				}
			}
			switch {
			case !held && moved != 1:
				t.Fatalf("a pair the tunnel set moved at tick %d, want the circle's second tick", moved)
			case held && moved >= 0 && moved < tc.ends:
				t.Fatalf("a pair with a live session moved at tick %d (%d sets after the first %d)", moved, len(p.sets.got[p.nodes[0].wg]), calls)
			case held && (moved < 0 || moved > tc.ends+2):
				t.Fatalf("a pair whose session ended at tick %d moved at tick %d", tc.ends, moved)
			}
		})
	}
}

func TestLeftPairCountsItsSessionOnTheMonotonicClock(t *testing.T) {
	p := newPlacement(t, 1)
	p.w.cfg.Now = time.Now
	handshake := time.Now().Add(-30 * time.Second).Round(0)
	p.sets.held[p.nodes[0].wg] = handshake
	p.round(p.nodes[0].record(t, 1, chain, "203.0.113.5:51820"))
	b, ok := p.w.best[p.snap.Peers[0].ID]
	switch {
	case !ok:
		t.Fatal("the pair is not placed")
	case b.seen == b.seen.Round(0):
		t.Fatalf("the session of a left pair is counted from %v, a time without a monotonic reading", b.seen)
	case b.seen.Sub(handshake).Abs() > time.Second || b.last != handshake:
		t.Fatalf("the session counts from %v (last %v), want the handshake at %v", b.seen, b.last, handshake)
	}
}

//go:build stand && linux

package chain

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	cmtcfg "github.com/cometbft/cometbft/config"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/anchor"
	"github.com/crn4/writ/anchor/anchortest"
	"github.com/crn4/writ/gate"
	"github.com/crn4/writ/roster"
)

type watched struct {
	mu     sync.Mutex
	roster *roster.Roster
	tries  []gate.Try
	fresh  atomic.Bool
	stale  atomic.Int64
	once   atomic.Bool
	update atomic.Bool
	head   ledgerHead
}

type ledgerHead struct {
	height, version uint64
	hash            [32]byte
}

func (w *watched) ledger() ledgerHead {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.head
}

func (w *watched) list() *roster.Roster {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.roster
}

func watch(t *testing.T, ctx context.Context, p Params) (*watched, chan struct{}) {
	t.Helper()
	ch, err := Open(context.Background(), p, slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})))
	if err != nil {
		t.Fatal(err)
	}
	w := &watched{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			ch.Step(sctx)
			cancel()
			if ch.Gate.Due(ch.Ledger.Height()) {
				if keys, err := gate.Anchors(ch.Ledger.State()); err == nil {
					ch.Round(ctx, keys, ch.Ledger.Height)
				}
			}
			fresh := ch.Gate.Fresh()
			if fresh {
				w.once.Store(true)
			} else if w.once.Load() {
				w.stale.Add(1)
			}
			w.fresh.Store(fresh)
			w.mu.Lock()
			w.roster = ch.Roster()
			w.tries = ch.Gate.Tries(w.tries)
			w.head = ledgerHead{height: ch.Ledger.Height(), version: ch.Ledger.Version(), hash: ch.Ledger.State().AppHash()}
			if ch.NeedsUpdate() {
				w.update.Store(true)
			}
			w.mu.Unlock()
			select {
			case <-ctx.Done():
			case <-time.After(300 * time.Millisecond):
			}
		}
	}()
	return w, done
}

func (w *watched) counted(url string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	i := slices.IndexFunc(w.tries, func(t gate.Try) bool { return t.Name == url })
	return i >= 0 && w.tries[i].OK != 0
}

func (w *watched) named(url string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.ContainsFunc(w.tries, func(t gate.Try) bool { return t.Name == url })
}

func (w *watched) await(t *testing.T, what string, within time.Duration, ok func(r *roster.Roster) bool) {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		if r := w.list(); r != nil && ok(r) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: not within %v; the client's anchors %+v", what, within, w.list())
		}
		time.Sleep(300 * time.Millisecond)
	}
}

func TestClientWithOnlyTheGenesisAnchorFollowsTheSet(t *testing.T) {
	s := anchortest.NewNetStand(t, 3, 0)
	a, b, d := s.Anchors[0], s.Anchors[1], s.Anchors[2]
	s.Genesis(0)
	s.Tune(a, func(nc *anchor.NodeConfig) {
		nc.P2P, nc.Service, nc.Reflect = "tcp://"+a.At(a.P2P), "tcp://"+a.At(a.SV), "udp://"+a.At(a.SV)
	})
	s.Start(a)
	s.WaitHeight(a, 2, 60*time.Second)
	s.Upgrade(a)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	light := config.Default().Light
	light.TrustHeight, light.TrustHash, light.Snapshot = 1, s.BlockHash(a, 1), false
	w, done := watch(t, ctx, Params{Genesis: s.GFile, Dir: t.TempDir(), Anchors: []config.Anchor{{URL: a.URL(), Reflect: a.At(a.SV), Relay: a.At(anchortest.RelayPort)}},
		RelayPort: anchortest.RelayPort, Light: light, Freshness: config.Freshness{TTL: config.Duration(8 * time.Second), Slack: config.Duration(12 * time.Second),
			Timeout: config.Duration(2 * time.Second), Lag: config.Duration(8 * time.Second), Window: config.Duration(time.Minute), PPM: 100, LogEvery: config.Duration(time.Minute)}})
	defer func() {
		cancel()
		<-done
	}()
	deadline := time.Now().Add(60 * time.Second)
	for !w.fresh.Load() {
		if time.Now().After(deadline) {
			t.Fatal("the client is not fresh with the genesis anchor")
		}
		time.Sleep(300 * time.Millisecond)
	}
	s.InitCLI()
	cfg := cmtcfg.DefaultConfig()
	cfg.SetRoot(a.Home)
	s.Must("chain", "init", "-genesis", cfg.GenesisFile(), "-rpc", a.URL())
	reach := func(r *roster.Roster, x *anchortest.NetAnchor) bool {
		return slices.Contains(r.URLs(), x.URL()) && slices.Contains(r.Reflectors(), netip.MustParseAddrPort(x.At(x.SV))) &&
			slices.Contains(r.Relays(), netip.MustParseAddrPort(x.At(anchortest.RelayPort)))
	}
	specB := s.Join(b, a)
	s.Must("anchor", "add", specB, "-key", "owner", "-wait", "2m")
	w.await(t, "the client takes the second anchor from the state", 60*time.Second, func(r *roster.Roster) bool { return reach(r, a) && reach(r, b) && r.Ignored == 0 })
	w.await(t, "the client counts an answer of the second anchor", 90*time.Second, func(*roster.Roster) bool { return w.counted(b.URL()) })
	specD := s.InitJoin(d, a, b)
	added := make(chan error, 1)
	var addDone sync.WaitGroup
	addDone.Add(1)
	t.Cleanup(addDone.Wait)
	go func() {
		defer addDone.Done()
		out, err := s.Run("anchor", "add", specD, "-key", "owner", "-wait", "2m")
		if err == nil && !strings.Contains(out, "to start") {
			err = fmt.Errorf("anchor add did not wait for the new anchor to start:\n%s", out)
		}
		added <- err
	}()
	time.Sleep(15 * time.Second)
	s.Serve(d)
	if err := <-added; err != nil {
		t.Fatalf("anchor add before the new anchor runs: %v", err)
	}
	w.await(t, "the client takes the third anchor from the state", 60*time.Second, func(r *roster.Roster) bool { return reach(r, a) && reach(r, b) && reach(r, d) })
	w.await(t, "the client counts an answer of the third anchor", 90*time.Second, func(*roster.Roster) bool { return w.counted(d.URL()) })
	s.Must("anchor", "remove", strings.Split(specD, ":")[0], "-key", "owner")
	w.await(t, "the client drops the removed anchor", 60*time.Second, func(r *roster.Roster) bool {
		return reach(r, a) && reach(r, b) && !slices.Contains(r.URLs(), d.URL())
	})
	w.await(t, "the removed anchor leaves the client's status", 30*time.Second, func(*roster.Roster) bool { return !w.named(d.URL()) && w.named(b.URL()) })
	time.Sleep(20 * time.Second)
	list := s.Must("anchor", "list")
	if strings.Count(list, "\nanchor ") != 2 {
		t.Fatalf("list:\n%s", list)
	}
	top := s.Height(a)
	s.WaitHeight(b, top+3, 30*time.Second)
	if out, err := s.Run("anchor", "remove", strings.Split(s.Anchors[0].Anchor.Validator, ":")[0], "-key", "owner"); err == nil || !strings.Contains(out, "no mature anchor") {
		t.Fatalf("removing the only mature anchor: %v\n%s", err, out)
	}
	if !w.fresh.Load() || w.stale.Load() != 0 {
		t.Fatalf("the client went stale %d times through the changes", w.stale.Load())
	}
}

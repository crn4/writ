package run

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crn4/writ/agent/chain"
	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/daemon"
	"github.com/crn4/writ/agent/dnsd"
	"github.com/crn4/writ/agent/nodeplan"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
)

type resolverParent struct {
	integrated bool
	err        error
	calls      int
}

func (p *resolverParent) Address(netip.Addr) error { return nil }
func (p *resolverParent) DNS() ([]*os.File, error) { return nil, nil }
func (p *resolverParent) Resolver() (bool, error)  { p.calls++; return p.integrated, p.err }

func TestDNSStateIsReadNotAsked(t *testing.T) {
	for _, c := range []struct {
		name       string
		names      bool
		served     int32
		integrated bool
		err        error
		before     string
		after      string
		calls      int
	}{
		{"disabled", false, 0, false, nil, "disabled", "disabled", 0},
		{"not served", true, 0, true, nil, "not served", "not served", 0},
		{"integrated", true, 1, true, nil, "served, integration unknown", "integrated", 1},
		{"not integrated", true, 1, false, nil, "served, integration unknown", "not integrated", 1},
		{"the parent does not answer", true, 1, true, errors.New("timeout"), "served, integration unknown", "served, integration unknown", 1},
	} {
		parent := &resolverParent{integrated: c.integrated, err: c.err}
		a := &Agent{plane: plane{parent: parent}}
		if c.names {
			a.names = &dnsd.Server{}
		}
		a.served.Store(c.served)
		for range 3 {
			if got := a.dnsState(); got != c.before {
				t.Fatalf("%s: before the check %q, want %q", c.name, got, c.before)
			}
		}
		a.checkDNS()
		for range 3 {
			if got := a.dnsState(); got != c.after {
				t.Fatalf("%s: after the check %q, want %q", c.name, got, c.after)
			}
		}
		if parent.calls != c.calls {
			t.Fatalf("%s: the parent was asked %d times, want %d", c.name, parent.calls, c.calls)
		}
	}
}

type idlePlan struct{}

func (idlePlan) Height() uint64                   { return 0 }
func (idlePlan) Anchors() ([]fresh.Anchor, error) { return nil, nil }
func (idlePlan) Generation() uint64               { return 0 }
func (idlePlan) Plan() (nodeplan.Plan, error)     { return nodeplan.Plan{}, nil }
func (idlePlan) Apply(nodeplan.Plan) (int, error) { return 0, nil }
func (idlePlan) Stale()                           {}
func (idlePlan) Sweep()                           {}

func TestPublicShowsTheSnapshotAttempts(t *testing.T) {
	key := func(seed string) op.PubKey {
		s := sha256.Sum256([]byte(seed))
		return op.PubKey{Alg: sig.Ed25519, Bytes: ed25519.NewKeyFromSeed(s[:]).Public().(ed25519.PublicKey)}
	}
	gen := writeGenesis(t, &genesis.Genesis{ChainID: "writ-test", Time: 1_800_000_000, Params: params.Default(), Threshold: 1,
		RootKeys: []genesis.Key{genesis.KeyOf(key("root"))},
		Anchors:  []genesis.Anchor{{Validator: hex.EncodeToString(make([]byte, 32)), Freshness: genesis.KeyOf(key("fresh"))}}})
	d := config.Default()
	d.Light.TrustHeight, d.Light.TrustHash, d.Light.Snapshot = 5, hex.EncodeToString(make([]byte, 32)), false
	dir := filepath.Join(t.TempDir(), "chain")
	p := chain.Params{Genesis: gen, Dir: dir, Anchors: []config.Anchor{{URL: "https://127.0.0.1:1"}}, Light: d.Light, Freshness: d.Freshness}
	if _, err := chain.Open(context.Background(), p, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ledger.tried"), []byte("5:"+hex.EncodeToString(make([]byte, 32))+":fails:2:true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p.Light.Snapshot = true
	ch, err := chain.Open(context.Background(), p, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	dm, err := daemon.New[nodeplan.Plan](daemon.Config{Tick: time.Second, Sweep: time.Second, Step: time.Second}, idlePlan{}, ch, idlePlan{}, idlePlan{}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	a := &Agent{d: dm, gate: ch.Gate, chain: ch}
	out := a.Public()
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if out.Snapshot != 3 || out.StopsAt != 0 || !strings.Contains(string(raw), `"snapshot_fails":3,"stops_at":0`) {
		t.Fatalf("the status after three failed attempts: %s", raw)
	}
}

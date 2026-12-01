package follow

import (
	"bytes"
	"flag"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/crn4/writ/agent/clock"
	"github.com/crn4/writ/agent/gate"
	"github.com/crn4/writ/anchor/anchortest"
	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/internal/tmpbin"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/op"
)

var anchorBin string

func TestMain(m *testing.M) {
	flag.Parse()
	if testing.Short() {
		os.Exit(m.Run())
	}
	dir, err := tmpbin.Dir()
	if err != nil {
		panic(err)
	}
	if anchorBin = os.Getenv("WRIT_ANCHOR_BIN"); anchorBin == "" {
		if anchorBin, err = anchortest.Build(dir, "../../anchor"); err != nil {
			panic(err)
		}
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

type osClock struct{}

func (osClock) Seconds() (uint64, error)    { return clock.Seconds() }
func (osClock) Boot() (fresh.BootID, error) { return clock.Boot() }

func netLedger(t *testing.T, c *anchortest.Cluster, dir string) *ledger.Ledger {
	t.Helper()
	if _, err := os.Stat(filepath.Join(dir, ledger.GenesisFile)); err != nil {
		if err := ledger.Init(dir, &c.G); err != nil {
			t.Fatal(err)
		}
	}
	l, err := ledger.Open(dir, fold.Ed25519P256{})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestPinnedOneAnchor(t *testing.T) {
	if testing.Short() {
		t.Skip("runs CometBFT nodes")
	}
	c := anchortest.New(t, anchorBin, 1)
	c.WaitHeight(0, 3)
	blocks, err := NewHTTPBlocks(c.URL(0), &http.Client{Transport: &http.Transport{TLSClientConfig: c.TLS()}}, 5*time.Second, 2<<20)
	if err != nil {
		t.Fatal(err)
	}
	first, err := blocks.Through(ctx, 1, 2)
	if err != nil || first.Last != 2 || len(first.Blocks) != 1 || len(first.Blocks[0].Txs) != 0 {
		t.Fatalf("the trusted block is not served empty: %+v %v", first, err)
	}
	var root Trust
	root.Height = 2
	copy(root.Hash[:], c.BlockHash(0, 2))
	dir := t.TempDir()
	l := netLedger(t, c, dir)

	forged := root
	forged.Hash[0] ^= 1
	refused, err := NewPinned(netLedger(t, c, t.TempDir()), forged, []Through{blocks}, time.Now, time.Hour, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := refused.Head(ctx, 2, forged.Hash); !Fatal(err) {
		t.Fatalf("another hash at the trusted height: %v", err)
	}
	if st, err := refused.Standing(); st != Refused || err == nil {
		t.Fatalf("standing %d %v", st, err)
	}

	var g *gate.Gate
	now := func() time.Time {
		if g == nil {
			return time.Now()
		}
		return g.Now()
	}
	p, err := NewPinned(l, root, []Through{blocks}, now, time.Hour, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	fp := fresh.RuleParams{TTL: 8, Eps: 12, Lag: 8, Window: 60, PPM: 100, Trust: 3600}
	ttl := time.Duration(fp.TTL) * time.Second
	endpoint := gate.NewHTTP(c.URL(0), &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{TLSClientConfig: c.TLS()}})
	g, err = gate.New(gate.Config{ChainID: []byte(anchortest.ChainID), Rule: fp, Timeout: 2 * time.Second, Drift: time.Minute,
		SavePath: filepath.Join(t.TempDir(), "fresh")}, []gate.Entry{{Name: c.URL(0), Endpoint: endpoint}}, p.HeaderCheck(5*time.Second), func(h uint64) ([]fresh.Signer, bool) {
		as, ok := l.AnchorsAfter(h)
		if !ok {
			return nil, false
		}
		return anchortls.Signers(l.State(), as)
	}, osClock{}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	tick := func() bool {
		if g.Due(l.Height()) {
			anchors, err := gate.Anchors(l.State())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := g.Round(ctx, anchors, l.Height); err != nil {
				t.Fatal(err)
			}
		}
		if st, err := p.Standing(); st == Refused {
			t.Fatal(err)
		}
		return g.Fresh()
	}
	until := func(limit time.Duration, what string, ok func() bool) {
		t.Helper()
		for start := time.Now(); !ok(); time.Sleep(300 * time.Millisecond) {
			if time.Since(start) > limit {
				t.Fatalf("%s: not within %v", what, limit)
			}
		}
	}
	until(40*time.Second, "fresh from heads of freshness answers", tick)
	if st, _ := p.Standing(); st != Trusted || l.Height() < 3 {
		t.Fatalf("standing %d at %d", st, l.Height())
	}

	member := anchortest.Key(t, "member")
	id := anchortest.Pub(&member).ID()
	c.Submit(0, c.Grant(&member, 1))
	until(ttl, "the Grant", func() bool { _, ok := l.State().KeyByID(id); return tick() && ok })
	revoke := op.Op{Counter: 2, Kind: op.KindRevokeSubject}
	revoke.Body.RevokeSubject = op.RevokeSubject{Subject: id}
	c.Submit(0, c.Sign(&revoke, true))
	until(ttl, "the revocation", func() bool {
		k, ok := l.State().KeyByID(id)
		return tick() && ok && l.State().Key(k).RevokedAt != 0
	})
	got := l.State().AppHash()
	c.WaitHeight(0, int64(l.Height())+1)
	if want := c.AppHash(0, int64(l.Height())+1); !bytes.Equal(got[:], want) {
		t.Fatalf("AppHash at %d differs from the anchor's", l.Height())
	}

	reopened := netLedger(t, c, filepath.Join(t.TempDir(), "copy"))
	if reopened.Height() != 0 {
		t.Fatal("a fresh ledger is not empty")
	}
	again, err := NewPinned(reopened, Trust{Height: int64(l.Height()), Hash: hashAt(t, c, int64(l.Height()))}, []Through{blocks}, time.Now, time.Hour, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	head := c.Height(0)
	if _, err := again.Head(ctx, uint64(head), [32]byte(c.BlockHash(0, head))); err != nil {
		t.Fatalf("from genesis to a recent trusted block and on: %v", err)
	}
	if reopened.State().AppHash() != l.State().AppHash() && reopened.Height() == l.Height() {
		t.Fatal("another state at the same height")
	}

	c.Kill(0)
	stale := time.Now()
	for g.Fresh() {
		tick()
		if time.Since(stale) > ttl+time.Second {
			t.Fatal("fresh past TTL without its anchor")
		}
		time.Sleep(300 * time.Millisecond)
	}
}

func hashAt(t *testing.T, c *anchortest.Cluster, h int64) [32]byte {
	t.Helper()
	b := c.BlockHash(0, h)
	if len(b) != 32 {
		t.Fatalf("hash of %d: %x", h, b)
	}
	return [32]byte(b)
}

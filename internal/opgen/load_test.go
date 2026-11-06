package opgen

import (
	"crypto/sha256"
	"os"
	"testing"
	"time"
)

func TestLoad(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  LoadConfig
		live int
		dead float64
	}{
		{"growth 500x10k", LoadConfig{Seed: 1, Mode: Growth, Nodes: 500, Ops: 10_000, P256: 10, Verify: true}, 500, 0},
		{"churn 500x10k", LoadConfig{Seed: 2, Mode: Churn, Nodes: 500, Ops: 10_000, P256: 10, Verify: true}, 450, 0.8},
	} {
		t.Run(tc.name, func(t *testing.T) {
			blocks, txs := 0, 0
			st, err := Load(tc.cfg, func(b *Block) error {
				blocks++
				txs += len(b.Txs)
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if st.Ops != tc.cfg.Ops || txs != tc.cfg.Ops || blocks != st.Blocks {
				t.Fatalf("ops %d, txs %d, blocks %d/%d", st.Ops, txs, blocks, st.Blocks)
			}
			dead := float64(st.Dead) / float64(st.Records)
			t.Logf("live nodes %d of %d, records %d, dead %.2f, kinds %v, sigs %d Ed25519 %d P-256", st.LiveNodes, st.Nodes, st.Records, dead, st.Kinds, st.Ed25519, st.P256)
			if st.LiveNodes < tc.live || dead < tc.dead || st.P256 == 0 {
				t.Fatalf("live nodes %d (want at least %d), dead %.2f (want at least %.2f), P-256 %d", st.LiveNodes, tc.live, dead, tc.dead, st.P256)
			}
			if err := st.State.CheckUnique(st.End); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func digest(t *testing.T, cfg LoadConfig) (*LoadStats, [32]byte) {
	t.Helper()
	h := sha256.New()
	st, err := Load(cfg, func(b *Block) error {
		for _, tx := range b.Txs {
			h.Write(tx)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return st, [32]byte(h.Sum(nil))
}

func TestLoadDeterministic(t *testing.T) {
	cfg := LoadConfig{Seed: 7, Mode: Churn, Nodes: 200, Ops: 12_000, P256: 5}
	a, ta := digest(t, cfg)
	b, tb := digest(t, cfg)
	if a.State.AppHash() != b.State.AppHash() || a.Kinds != b.Kinds || ta != tb {
		t.Fatal("the same seed gave two histories")
	}
	if a.P256 == 0 || a.Kinds[11] == 0 {
		t.Fatalf("the history lacks P-256 signatures or Adopts: %v", a.Kinds)
	}
	cfg.Seed++
	c, err := Load(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.State.AppHash() == a.State.AppHash() {
		t.Fatal("another seed gave the same history")
	}
}

func TestLoadLarge(t *testing.T) {
	grid := os.Getenv("OPGEN_LARGE")
	if grid == "" {
		t.Skip("OPGEN_LARGE=growth|churn|churn5k runs the large grids")
	}
	cfg := LoadConfig{Seed: 3, Mode: Growth, Nodes: 50_000, Ops: 200_000, P256: 10}
	switch grid {
	case "churn":
		cfg.Mode, cfg.Ops = Churn, 1_000_000
	case "churn5k":
		cfg.Mode, cfg.Nodes, cfg.Ops = Churn, 5000, 100_000
	}
	start := time.Now()
	bytes := 0
	st, err := Load(cfg, func(b *Block) error {
		for _, tx := range b.Txs {
			bytes += len(tx)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	took := time.Since(start)
	t.Logf("%s: %d ops in %v (%.0f ops/s), %d bytes of txs, live nodes %d of %d, records %d, dead %.3f, sigs %d Ed25519 %d P-256",
		grid, st.Ops, took, float64(st.Ops)/took.Seconds(), bytes, st.LiveNodes, st.Nodes, st.Records, float64(st.Dead)/float64(st.Records), st.Ed25519, st.P256)
	t.Logf("adopt facts by decile %v, adopt eras by decile %v", st.AdoptFacts, st.AdoptEras)
	t.Logf("dead eras %d of %d; dead facts by kind code (0 node, 1 tag, 2 allow, 3 route, 5 pool) %v of %v", st.ErasDead, st.Eras, st.FactsDead, st.Facts)
	t.Logf("ops by kind %v", st.Kinds)
}

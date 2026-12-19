package anchor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	cmtcfg "github.com/cometbft/cometbft/config"
	cmtjson "github.com/cometbft/cometbft/libs/json"
	"github.com/cometbft/cometbft/libs/log"
	"github.com/cometbft/cometbft/p2p"
	rpchttp "github.com/cometbft/cometbft/rpc/client/http"

	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/internal/proctest"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
)

func keyedHome(t *testing.T) (string, genesis.Anchor, string) {
	t.Helper()
	tn := Testnet{Dir: t.TempDir(), Anchors: 1}
	as, err := tn.Keys()
	if err != nil {
		t.Fatal(err)
	}
	return tn.Home(0), as[0], string(tn.NodeIDs()[0])
}

func otherAnchors(t *testing.T, n int) ([]genesis.Anchor, []string) {
	t.Helper()
	tn := Testnet{Dir: t.TempDir(), Anchors: n}
	as, err := tn.Keys()
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, id := range tn.NodeIDs() {
		ids = append(ids, string(id))
	}
	return as, ids
}

func fourGenesis(t *testing.T, anchors []genesis.Anchor) genesis.Genesis {
	t.Helper()
	root := key(t, "root")
	return genesis.Genesis{ChainID: "writ-four", Time: uint64(time.Now().Unix()), Params: params.Default(), Threshold: 1,
		RootKeys: []genesis.Key{genesis.KeyOf(pub(&root))}, Anchors: anchors}
}

type initCase struct {
	name   string
	setup  func(t *testing.T, home string, own genesis.Anchor, id string) (genesis.Genesis, Setup)
	err    error
	keep   string
	public string
}

func TestInit(t *testing.T) {
	others, ids := otherAnchors(t, 3)
	peers := func(ids ...string) []string {
		var out []string
		for i, id := range ids {
			out = append(out, fmt.Sprintf("%s@192.0.2.%d:26656", id, i+1))
		}
		return out
	}
	pulse := []string{"https://192.0.2.1:26660", "https://192.0.2.2:26660", "https://192.0.2.3:26660"}
	named := func(t *testing.T, own genesis.Anchor) genesis.Genesis {
		return fourGenesis(t, append([]genesis.Anchor{own}, others...))
	}
	plain := func(t *testing.T, _ string, own genesis.Anchor, _ string) (genesis.Genesis, Setup) {
		return named(t, own), Setup{Peers: peers(ids...), PulsePeers: pulse}
	}
	write := func(t *testing.T, path, text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	addressed := func(t *testing.T, own genesis.Anchor, ownEndpoint string) genesis.Genesis {
		own.Endpoint = ownEndpoint
		g := named(t, own)
		g.AppVersion = 1
		for i := range others {
			g.Anchors[i+1].Endpoint = fmt.Sprintf("192.0.2.%d:26660/26656/%s", i+1, ids[i])
		}
		return g
	}
	cases := []initCase{
		{name: "a home named by the genesis", setup: plain},
		{name: "a genesis with endpoints needs no peers", public: "192.0.2.10:26660", setup: func(t *testing.T, _ string, own genesis.Anchor, id string) (genesis.Genesis, Setup) {
			return addressed(t, own, "192.0.2.10:26660/26656/"+id), Setup{}
		}},
		{name: "a genesis with endpoints and peers given", err: ErrGenesisPeers, setup: func(t *testing.T, _ string, own genesis.Anchor, id string) (genesis.Genesis, Setup) {
			return addressed(t, own, "192.0.2.10:26660/26656/"+id), Setup{Peers: peers(ids...)}
		}},
		{name: "a genesis with endpoints and pulse peers given", err: ErrGenesisPeers, setup: func(t *testing.T, _ string, own genesis.Anchor, id string) (genesis.Genesis, Setup) {
			return addressed(t, own, "192.0.2.10:26660/26656/"+id), Setup{PulsePeers: pulse[:1]}
		}},
		{name: "a genesis endpoint with another service port", err: ErrGenesisEndpoint, setup: func(t *testing.T, _ string, own genesis.Anchor, id string) (genesis.Genesis, Setup) {
			return addressed(t, own, "192.0.2.10:26668/26656/"+id), Setup{}
		}},
		{name: "a genesis endpoint on its own service port", public: "192.0.2.10:26668", setup: func(t *testing.T, _ string, own genesis.Anchor, id string) (genesis.Genesis, Setup) {
			return addressed(t, own, "192.0.2.10:26668/26666/"+id), Setup{P2P: "tcp://0.0.0.0:26666", Service: "tcp://0.0.0.0:26668", Reflect: "udp://0.0.0.0:26668"}
		}},
		{name: "a genesis at rules this release does not implement", err: ErrRules, setup: func(t *testing.T, _ string, own genesis.Anchor, id string) (genesis.Genesis, Setup) {
			g := addressed(t, own, "192.0.2.10:26660/26656/"+id)
			g.AppVersion = fold.Rules + 1
			return g, Setup{}
		}},
		{name: "a single anchor with an endpoint open to the network", public: "192.0.2.10:26660", setup: func(t *testing.T, _ string, own genesis.Anchor, id string) (genesis.Genesis, Setup) {
			own.Endpoint = "192.0.2.10:26660/26656/" + id
			g := fourGenesis(t, []genesis.Anchor{own})
			g.AppVersion = 1
			return g, Setup{}
		}},
		{name: "a genesis endpoint with another node ID", err: ErrGenesisEndpoint, setup: func(t *testing.T, _ string, own genesis.Anchor, _ string) (genesis.Genesis, Setup) {
			return addressed(t, own, "192.0.2.10:26660/26656/"+strings.Repeat("01", 20)), Setup{}
		}},
		{name: "a genesis endpoint with another p2p port", err: ErrGenesisEndpoint, setup: func(t *testing.T, _ string, own genesis.Anchor, id string) (genesis.Genesis, Setup) {
			return addressed(t, own, "192.0.2.10:26660/26666/"+id), Setup{}
		}},
		{name: "a genesis endpoint with p2p on loopback", err: ErrGenesisEndpoint, setup: func(t *testing.T, _ string, own genesis.Anchor, id string) (genesis.Genesis, Setup) {
			return addressed(t, own, "192.0.2.10:26660/26656/"+id), Setup{P2P: "tcp://127.0.0.1:26656"}
		}},
		{name: "-endpoint with a genesis endpoint", err: ErrGenesisAddr, setup: func(t *testing.T, _ string, own genesis.Anchor, id string) (genesis.Genesis, Setup) {
			return addressed(t, own, "192.0.2.10:26660/26656/"+id), Setup{Endpoint: "192.0.2.10:26660"}
		}},
		{name: "a home with its own addresses", setup: func(t *testing.T, _ string, own genesis.Anchor, _ string) (genesis.Genesis, Setup) {
			return named(t, own), Setup{P2P: "tcp://192.0.2.10:1000", RPC: "tcp://127.0.0.1:1001", Service: "tcp://192.0.2.10:1002", Reflect: "udp://192.0.2.10:1002", Peers: peers(ids...), PulsePeers: pulse}
		}},
		{name: "a home without keys", err: ErrNoKeys, setup: func(t *testing.T, home string, own genesis.Anchor, id string) (genesis.Genesis, Setup) {
			if err := os.Remove(filepath.Join(home, FreshnessFile)); err != nil {
				t.Fatal(err)
			}
			return plain(t, home, own, id)
		}},
		{name: "a validator key file without its public key", err: ErrNoKeys, setup: func(t *testing.T, home string, own genesis.Anchor, id string) (genesis.Genesis, Setup) {
			write(t, filepath.Join(home, "config", "priv_validator_key.json"), `{"address": "00", "priv_key": {"type": "tendermint/PrivKeyEd25519", "value": ""}}`)
			return plain(t, home, own, id)
		}},
		{name: "a null public key", err: ErrNoKeys, setup: func(t *testing.T, home string, own genesis.Anchor, id string) (genesis.Genesis, Setup) {
			write(t, filepath.Join(home, "config", "priv_validator_key.json"), `{"pub_key": null}`)
			return plain(t, home, own, id)
		}},
		{name: "only the public key is read", setup: func(t *testing.T, home string, own genesis.Anchor, id string) (genesis.Genesis, Setup) {
			path := filepath.Join(home, "config", "priv_validator_key.json")
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var f struct {
				PubKey json.RawMessage `json:"pub_key"`
			}
			if err := json.Unmarshal(b, &f); err != nil {
				t.Fatal(err)
			}
			write(t, path, `{"pub_key": `+string(f.PubKey)+`, "priv_key": "not a key"}`)
			return plain(t, home, own, id)
		}},
		{name: "a home that signed", err: ErrUsed, setup: func(t *testing.T, home string, own genesis.Anchor, id string) (genesis.Genesis, Setup) {
			write(t, filepath.Join(home, "data", "priv_validator_state.json"), `{"height": "5", "round": 0, "step": 3}`)
			return plain(t, home, own, id)
		}},
		{name: "a home with blocks", err: ErrUsed, setup: func(t *testing.T, home string, own genesis.Anchor, id string) (genesis.Genesis, Setup) {
			if err := os.MkdirAll(filepath.Join(home, "data", "blockstore.db"), 0o700); err != nil {
				t.Fatal(err)
			}
			return plain(t, home, own, id)
		}},
		{name: "a home with a writ state", err: ErrUsed, setup: func(t *testing.T, home string, own genesis.Anchor, id string) (genesis.Genesis, Setup) {
			if err := os.MkdirAll(filepath.Join(home, "writ"), 0o700); err != nil {
				t.Fatal(err)
			}
			return plain(t, home, own, id)
		}},
		{name: "a genesis without this home", err: ErrNotAnchor, setup: func(t *testing.T, _ string, _ genesis.Anchor, _ string) (genesis.Genesis, Setup) {
			more, _ := otherAnchors(t, 1)
			return fourGenesis(t, append(more, others...)), Setup{Peers: peers(ids...), PulsePeers: pulse}
		}},
		{name: "a genesis naming this home's validator with another freshness key", err: ErrNotAnchor, setup: func(t *testing.T, _ string, own genesis.Anchor, _ string) (genesis.Genesis, Setup) {
			more, _ := otherAnchors(t, 1)
			own.Freshness = more[0].Freshness
			return named(t, own), Setup{Peers: peers(ids...), PulsePeers: pulse}
		}},
		{name: "a peer missing", err: ErrPeers, setup: func(t *testing.T, _ string, own genesis.Anchor, _ string) (genesis.Genesis, Setup) {
			return named(t, own), Setup{Peers: peers(ids[:2]...), PulsePeers: pulse}
		}},
		{name: "a pulse peer missing", err: ErrPeers, setup: func(t *testing.T, _ string, own genesis.Anchor, _ string) (genesis.Genesis, Setup) {
			return named(t, own), Setup{Peers: peers(ids...), PulsePeers: pulse[:2]}
		}},
		{name: "this home as its own peer", err: ErrPeers, setup: func(t *testing.T, _ string, own genesis.Anchor, id string) (genesis.Genesis, Setup) {
			return named(t, own), Setup{Peers: peers(ids[0], ids[1], id), PulsePeers: pulse}
		}},
		{name: "this home as its own peer in upper case", err: ErrPeers, setup: func(t *testing.T, _ string, own genesis.Anchor, id string) (genesis.Genesis, Setup) {
			return named(t, own), Setup{Peers: peers(ids[0], ids[1], strings.ToUpper(id)), PulsePeers: pulse}
		}},
		{name: "one peer at two hosts", err: ErrPeers, setup: func(t *testing.T, _ string, own genesis.Anchor, _ string) (genesis.Genesis, Setup) {
			return named(t, own), Setup{Peers: peers(ids[0], ids[1], ids[0]), PulsePeers: pulse}
		}},
		{name: "a peer with a scheme", err: ErrPeers, setup: func(t *testing.T, _ string, own genesis.Anchor, _ string) (genesis.Genesis, Setup) {
			p := peers(ids...)
			return named(t, own), Setup{Peers: []string{p[0], p[1], "tcp://" + p[2]}, PulsePeers: pulse}
		}},
		{name: "a single anchor open to the network", err: ErrConfig, setup: func(t *testing.T, _ string, own genesis.Anchor, _ string) (genesis.Genesis, Setup) {
			return fourGenesis(t, []genesis.Anchor{own}), Setup{P2P: "tcp://0.0.0.0:26656"}
		}},
		{name: "a single anchor with no p2p address", err: ErrConfig, setup: func(t *testing.T, _ string, own genesis.Anchor, _ string) (genesis.Genesis, Setup) {
			return fourGenesis(t, []genesis.Anchor{own}), Setup{}
		}},
		{name: "a single anchor on loopback", setup: func(t *testing.T, _ string, own genesis.Anchor, _ string) (genesis.Genesis, Setup) {
			return fourGenesis(t, []genesis.Anchor{own}), Setup{P2P: "tcp://127.0.0.1:26656"}
		}},
		{name: "a peer without an ID", err: ErrPeers, setup: func(t *testing.T, _ string, own genesis.Anchor, _ string) (genesis.Genesis, Setup) {
			return named(t, own), Setup{Peers: []string{peers(ids...)[0], peers(ids...)[1], "192.0.2.9:26656"}, PulsePeers: pulse}
		}},
		{name: "a pulse peer over plain HTTP", err: ErrPeers, setup: func(t *testing.T, _ string, own genesis.Anchor, _ string) (genesis.Genesis, Setup) {
			return named(t, own), Setup{Peers: peers(ids...), PulsePeers: []string{pulse[0], pulse[1], "http://192.0.2.3:26660"}}
		}},
		{name: "a pulse peer with a fragment", err: ErrPeers, setup: func(t *testing.T, _ string, own genesis.Anchor, _ string) (genesis.Genesis, Setup) {
			return named(t, own), Setup{Peers: peers(ids...), PulsePeers: []string{pulse[0], pulse[1], "https://192.0.2.3:26660#x"}}
		}},
		{name: "a pulse peer twice", err: ErrPeers, setup: func(t *testing.T, _ string, own genesis.Anchor, _ string) (genesis.Genesis, Setup) {
			return named(t, own), Setup{Peers: peers(ids...), PulsePeers: []string{"https://a.example:1", "https://b.example:1", "https://A.example:1"}}
		}},
		{name: "an RPC address open to the network", err: ErrConfig, setup: func(t *testing.T, _ string, own genesis.Anchor, _ string) (genesis.Genesis, Setup) {
			return named(t, own), Setup{RPC: "tcp://0.0.0.0:26657", Peers: peers(ids...), PulsePeers: pulse}
		}},
		{name: "a home with a node.json", err: ErrInitialized, keep: NodeFile, setup: func(t *testing.T, home string, own genesis.Anchor, id string) (genesis.Genesis, Setup) {
			write(t, filepath.Join(home, NodeFile), "marker")
			return plain(t, home, own, id)
		}},
		{name: "a home with a genesis", err: ErrInitialized, keep: "config/genesis.json", setup: func(t *testing.T, home string, own genesis.Anchor, id string) (genesis.Genesis, Setup) {
			write(t, filepath.Join(home, "config", "genesis.json"), "marker")
			return plain(t, home, own, id)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home, own, id := keyedHome(t)
			g, s := tc.setup(t, home, own, id)
			done, err := Init(home, &g, &s)
			if !errors.Is(err, tc.err) {
				t.Fatalf("got %v, want %v", err, tc.err)
			}
			cfg := cmtcfg.DefaultConfig()
			cfg.SetRoot(home)
			if tc.err != nil {
				for _, f := range []string{"config/genesis.json", NodeFile} {
					b, err := os.ReadFile(filepath.Join(home, f))
					switch {
					case f == tc.keep && string(b) != "marker":
						t.Fatalf("%s was changed: %q", f, b)
					case f != tc.keep && err == nil:
						t.Fatalf("a refused init wrote %s", f)
					}
				}
				return
			}
			if !done.Anchor.Same(own) || done.Anchor.Endpoint != "" || string(done.Node) != id {
				t.Fatalf("init names %+v %s", done.Anchor, done.Node)
			}
			doc, err := CometGenesis(&g)
			if err != nil {
				t.Fatal(err)
			}
			want, err := cmtjson.MarshalIndent(doc, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(cfg.GenesisFile())
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) || done.Genesis != sha256.Sum256(got) {
				t.Fatalf("genesis %s, sum %x", got, done.Genesis)
			}
			nc, err := LoadNodeConfig(home)
			if err != nil {
				t.Fatal(err)
			}
			def := DefaultNodeConfig(home)
			addr := func(set, d string) string {
				if set != "" {
					return set
				}
				return d
			}
			comet := nc.comet(home)
			cc := comet.P2P
			if nc.PublicEndpoint != tc.public {
				t.Fatalf("public_endpoint %q, want %q", nc.PublicEndpoint, tc.public)
			}
			if nc.LocalPeers || !comet.FilterPeers || cc.PexReactor || cc.MaxNumInboundPeers != def.MaxInboundPeers || cc.UnconditionalPeerIDs != strings.Join(ids[:len(s.Peers)], ",") || !slices.Equal(nc.Peers, s.Peers) || !slices.Equal(nc.PulsePeers, s.PulsePeers) ||
				nc.P2P != addr(s.P2P, def.P2P) || nc.RPC != addr(s.RPC, def.RPC) || nc.Service != addr(s.Service, def.Service) || nc.Reflect != addr(s.Reflect, def.Reflect) {
				t.Fatalf("node.json %+v", nc)
			}
		})
	}
}

func specAnchor(t *testing.T, spec string) genesis.Anchor {
	t.Helper()
	v, f, ok := strings.Cut(spec, ":")
	raw, err := hex.DecodeString(f)
	if !ok || err != nil {
		t.Fatalf("spec %q", spec)
	}
	pk, err := op.NewPubKey(sig.Ed25519, raw)
	if err != nil {
		t.Fatal(err)
	}
	return genesis.Anchor{Validator: v, Freshness: genesis.KeyOf(pk)}
}

func TestFourHomesFromPublicKeys(t *testing.T) {
	if testing.Short() {
		t.Skip("runs CometBFT nodes")
	}
	base := freeBase(t, 4)
	dir := t.TempDir()
	port := func(i, k int) int { return base + 3*i + k }
	homes, ids := make([]string, 4), make([]string, 4)
	var anchors []genesis.Anchor
	for i := range 4 {
		out, err := exec.Command(anchorBin, "keys", "-dir", filepath.Join(dir, fmt.Sprintf("host-%d", i)), "-n", "1").Output()
		if err != nil {
			t.Fatal(err)
		}
		f := strings.Fields(strings.Split(string(out), "\n")[0])
		if len(f) != 3 {
			t.Fatalf("keys printed %q", out)
		}
		homes[i], ids[i] = f[0], f[2]
		anchors = append(anchors, specAnchor(t, f[1]))
	}
	g := fourGenesis(t, anchors)
	b, err := genesis.Marshal(&g)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "writ-genesis.json")
	if err := os.WriteFile(file, b, 0o644); err != nil {
		t.Fatal(err)
	}
	var sums []string
	for i, home := range homes {
		var peers, pulse []string
		for j := range 4 {
			if j != i {
				peers = append(peers, fmt.Sprintf("%s@127.0.0.1:%d", ids[j], port(j, 0)))
				pulse = append(pulse, fmt.Sprintf("https://127.0.0.1:%d", port(j, 2)))
			}
		}
		out, err := exec.Command(anchorBin, "init", home, "-genesis", file, "-peers", strings.Join(peers, ","), "-pulse-peers", strings.Join(pulse, ","),
			"-p2p", fmt.Sprintf("tcp://127.0.0.1:%d", port(i, 0)), "-rpc", fmt.Sprintf("tcp://127.0.0.1:%d", port(i, 1)),
			"-service", fmt.Sprintf("tcp://127.0.0.1:%d", port(i, 2)), "-reflect", fmt.Sprintf("udp://127.0.0.1:%d", port(i, 2))).CombinedOutput()
		if err != nil {
			t.Fatalf("init: %v\n%s", err, out)
		}
		_, sum, ok := strings.Cut(strings.TrimSpace(string(out)), "sha256 ")
		if !ok {
			t.Fatalf("init printed %q", out)
		}
		gb, err := os.ReadFile(filepath.Join(home, "config", "genesis.json"))
		if err != nil {
			t.Fatal(err)
		}
		if fmt.Sprintf("%x", sha256.Sum256(gb)) != sum {
			t.Fatalf("init printed %s for a genesis file with another sum", sum)
		}
		sums = append(sums, sum)
		nc, err := LoadNodeConfig(home)
		if err != nil {
			t.Fatal(err)
		}
		nc.LocalPeers, nc.CommitTimeoutMS, nc.App.RenewalSeconds = true, 300, 1
		if err := SaveNodeConfig(home, &nc); err != nil {
			t.Fatal(err)
		}
	}
	for _, s := range sums[1:] {
		if s != sums[0] {
			t.Fatalf("the homes hold different genesis files: %q", sums)
		}
	}
	procs := make([]*exec.Cmd, 4)
	t.Cleanup(func() {
		for _, p := range procs {
			if p != nil {
				p.Process.Kill()
				p.Wait()
			}
		}
	})
	for i, home := range homes {
		cmd := exec.Command(anchorBin, "run", home)
		cmd.Env = append(os.Environ(), "GOMAXPROCS=1")
		proctest.Child(cmd)
		logf, err := os.Create(filepath.Join(home, "anchor.log"))
		if err != nil {
			t.Fatal(err)
		}
		cmd.Stdout, cmd.Stderr = logf, logf
		err = cmd.Start()
		logf.Close()
		if err != nil {
			t.Fatal(err)
		}
		procs[i] = cmd
	}
	deadline := time.Now().Add(90 * time.Second)
	for i := range homes {
		cl, err := rpchttp.New(fmt.Sprintf("tcp://127.0.0.1:%d", port(i, 1)), "/websocket")
		if err != nil {
			t.Fatal(err)
		}
		for {
			st, err := cl.Status(context.Background())
			if err == nil && st.SyncInfo.LatestBlockHeight >= 3 && st.NodeInfo.Network == g.ChainID {
				break
			}
			if time.Now().After(deadline) {
				log, _ := os.ReadFile(filepath.Join(homes[i], "anchor.log"))
				t.Fatalf("anchor %d does not reach block 3: %v\n%s", i, err, log[max(0, len(log)-3000):])
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
}

type fakeDialer struct {
	mu     sync.Mutex
	have   map[string]bool
	dialed []string
	done   chan struct{}
}

func (f *fakeDialer) IsDialingOrExistingAddress(a *p2p.NetAddress) bool { return f.have[string(a.ID)] }

func (f *fakeDialer) DialPeerWithAddress(a *p2p.NetAddress) error {
	f.mu.Lock()
	f.dialed = append(f.dialed, string(a.ID))
	f.mu.Unlock()
	f.done <- struct{}{}
	return nil
}

func TestRedial(t *testing.T) {
	_, ids := otherAnchors(t, 3)
	peers := []string{ids[0] + "@192.0.2.1:26656", ids[1] + "@192.0.2.2:26656", "not a peer", ids[2] + "@192.0.2.3:26656"}
	for _, tc := range []struct {
		name string
		have []string
		want []string
	}{
		{name: "every peer connected", have: ids},
		{name: "no peer connected", want: ids},
		{name: "one peer lost", have: ids[:2], want: ids[2:]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeDialer{have: map[string]bool{}, done: make(chan struct{}, len(peers))}
			for _, id := range tc.have {
				f.have[id] = true
			}
			redial(f, peers, log.NewNopLogger())
			for range tc.want {
				select {
				case <-f.done:
				case <-time.After(5 * time.Second):
					t.Fatal("no dial")
				}
			}
			time.Sleep(50 * time.Millisecond)
			f.mu.Lock()
			defer f.mu.Unlock()
			want := slices.Sorted(slices.Values(tc.want))
			slices.Sort(f.dialed)
			if !slices.Equal(f.dialed, want) {
				t.Fatalf("dialed %q, want %q", f.dialed, tc.want)
			}
		})
	}
}

func TestAnchorRedialsItsPeers(t *testing.T) {
	if testing.Short() {
		t.Skip("runs a CometBFT node")
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var dials atomic.Int32
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			dials.Add(1)
			c.Close()
		}
	}()
	tn := Testnet{Dir: t.TempDir(), Anchors: 1, Host: "127.0.0.1", BasePort: freeBase(t, 1), CommitMS: 300}
	g := fourGenesis(t, nil)
	if err := tn.Generate(&g); err != nil {
		t.Fatal(err)
	}
	_, ids := otherAnchors(t, 1)
	nc, err := LoadNodeConfig(tn.Home(0))
	if err != nil {
		t.Fatal(err)
	}
	nc.RedialSeconds, nc.Peers = 1, []string{ids[0] + "@" + l.Addr().String()}
	if err := SaveNodeConfig(tn.Home(0), &nc); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(anchorBin, "run", tn.Home(0))
	cmd.Env = append(os.Environ(), "GOMAXPROCS=1")
	proctest.Child(cmd)
	logf, err := os.Create(filepath.Join(tn.Home(0), "anchor.log"))
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdout, cmd.Stderr = logf, logf
	err = cmd.Start()
	logf.Close()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	deadline := time.Now().Add(60 * time.Second)
	for dials.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
	}
	first := dials.Load()
	time.Sleep(10 * time.Second)
	if n := dials.Load() - first; first == 0 || n < 6 {
		log, _ := os.ReadFile(filepath.Join(tn.Home(0), "anchor.log"))
		t.Fatalf("the anchor dialed its missing peer %d times in 10 s:\n%s", n, log[max(0, len(log)-3000):])
	}
}

func TestProposalBelowLightBytes(t *testing.T) {
	for _, c := range []struct {
		light int
		ok    bool
	}{
		{256 << 10, true},
		{176 << 10, true},
		{176<<10 - 1, false},
		{64 << 10, false},
	} {
		nc := DefaultNodeConfig(t.TempDir())
		nc.App.Dir = filepath.Join(t.TempDir(), "writ")
		nc.Blocks.LightBytes = c.light
		if err := nc.Validate(); (err == nil) != c.ok || err != nil && !strings.Contains(err.Error(), "blocks.light_bytes") {
			t.Errorf("light_bytes %d: %v", c.light, err)
		}
		if !c.ok {
			continue
		}
		if got := nc.comet(t.TempDir()).Mempool.MaxTxBytes; got != 160<<10 {
			t.Errorf("the mempool takes %d", got)
		}
		app, err := nc.newApp(fold.Ed25519P256{})
		if err != nil {
			t.Fatal(err)
		}
		if app.proposal != int64(c.light-16<<10+8) {
			t.Errorf("light_bytes %d: a proposal of %d bytes", c.light, app.proposal)
		}
	}
}

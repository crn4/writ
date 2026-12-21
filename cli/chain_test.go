package cli

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/bundle"
	"github.com/crn4/writ/cli/chain"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

type fakeChain struct {
	mu           sync.Mutex
	pending      [][]byte
	root         Head
	rootErr      error
	err          error
	roots        int
	need         uint64
	links        []Link
	boots        int
	bootAt       uint64
	bootLink     *Link
	bootErr      error
	bootStranger bool
	bootSet      *sig.PrivateKey
	bootGenesis  *sig.PrivateKey
	seen         [][]byte
	other        []byte
	blank        int
	step         uint64
}

func (f *fakeChain) Root(_ context.Context, l *ledger.Ledger, k *Link) (Head, error) {
	f.roots++
	f.links = append(f.links, *k)
	return f.root, f.rootErr
}

func (f *fakeChain) Follow(_ context.Context, l *ledger.Ledger, k *Link, need uint64) (Head, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.need = need
	f.links = append(f.links, *k)
	if f.err != nil {
		return Head{}, f.err
	}
	if len(f.pending) > 0 {
		if err := l.ApplyAt(l.Height()+1, f.pending, l.Time()+1); err != nil {
			return Head{}, err
		}
		f.pending = nil
	}
	for ; f.blank > 0; f.blank-- {
		if err := l.Tick(l.Height()+1, l.Time()+max(f.step, 1)); err != nil {
			return Head{}, err
		}
	}
	return Head{Height: l.Height() + 3, Hash: [32]byte{7}, Time: l.Time()}, nil
}

func (f *fakeChain) Boot(_ context.Context, dir string, g *genesis.Genesis, k *Link) (uint64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.boots++
	f.bootLink = k
	if f.bootErr != nil {
		return 0, f.bootErr
	}
	if f.bootAt == 0 {
		return 0, fmt.Errorf("%w: 404", ErrBootNoSnapshot)
	}
	if f.bootSet != nil {
		at := *g
		at.Anchors = []genesis.Anchor{{Validator: strings.Repeat("ab", 32), Freshness: genesis.KeyOf(opPub(f.bootSet))}}
		if err := ledger.Init(dir, &at); err != nil {
			return 0, err
		}
		cert := f.bootSet
		if f.bootStranger {
			cert = f.bootGenesis
		}
		pk := genesis.KeyOf(opPub(cert))
		opk, err := pk.PubKey()
		if err != nil {
			return 0, err
		}
		c, err := anchortls.New(cert, opk.ID(), []byte(g.ChainID), time.Now(), time.Now().Add(time.Hour), rand.Reader)
		if err != nil {
			return 0, err
		}
		x, err := x509.ParseCertificate(c.Certificate[0])
		if err != nil {
			return 0, err
		}
		return f.bootAt, k.TLS.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{x}})
	}
	if f.bootStranger {
		priv, err := sig.GenerateKey(sig.Ed25519, rand.Reader)
		if err != nil {
			return 0, err
		}
		c, err := anchortls.New(&priv, op.KeyID{9}, []byte(g.ChainID), time.Now(), time.Now().Add(time.Hour), rand.Reader)
		if err != nil {
			return 0, err
		}
		x, err := x509.ParseCertificate(c.Certificate[0])
		if err != nil {
			return 0, err
		}
		if err := k.TLS.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{x}}); err != nil {
			return 0, err
		}
	}
	return f.bootAt, ledger.Init(dir, g)
}

func (f *fakeChain) add(tx []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pending = append(f.pending, tx)
}

func (s *shell) asChain(t *testing.T, cfg string) *fakeChain {
	t.Helper()
	g := s.ledger().Genesis()
	if err := os.RemoveAll(s.e.Config.Dev()); err != nil {
		t.Fatal(err)
	}
	if err := ledger.Init(s.e.Config.Chain(), &g); err != nil {
		t.Fatal(err)
	}
	writeChain(t, s, cfg)
	f := &fakeChain{root: Head{Height: 1, Hash: [32]byte{1}}}
	s.e.Chain = f
	return f
}

func writeChain(t *testing.T, s *shell, cfg string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(s.e.Config.Chain(), chainFile), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
}

func chainJSON(rpc ...string) string {
	b, _ := json.Marshal(rpc)
	return fmt.Sprintf(`{"rpc": %s, "trust_period_seconds": 600, "timeout_seconds": 2, "max_lag_seconds": 60, "poll_ms": 10}`, b)
}

const nowhere = "https://127.0.0.1:1"

type answer int

const (
	commits answer = iota
	lies
	rejectsButCommits
	rejects
	dropsButCommits
	errsButCommits
	errs
	commitsAnother
	badGateway
	rejectsDaily
	rejectsFirst
	liesFirst
	liesSecond
)

func txCallAsGet(r *http.Request) bool {
	if r.Method != http.MethodPost || r.URL.Path != "/" {
		return true
	}
	var call struct {
		Method string `json:"method"`
		Params struct {
			Tx []byte `json:"tx"`
		} `json:"params"`
	}
	if json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&call) != nil || !strings.HasPrefix(call.Method, "broadcast_tx_") {
		return false
	}
	r.URL.Path, r.URL.RawQuery = "/"+call.Method, "tx=0x"+hex.EncodeToString(call.Params.Tx)
	return true
}

func rpcServerAs(t *testing.T, sh *shell, signer string, f *fakeChain, a *answer) *httptest.Server {
	t.Helper()
	height := 0
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !txCallAsGet(r) || r.URL.Path != "/broadcast_tx_commit" {
			http.NotFound(w, r)
			return
		}
		tx, err := hex.DecodeString(strings.TrimPrefix(r.URL.Query().Get("tx"), "0x"))
		if err != nil {
			http.Error(w, "bad tx", http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		f.seen = append(f.seen, tx)
		first, second := len(f.seen) == 1, len(f.seen) == 2
		f.mu.Unlock()
		if *a == commits || *a == rejectsButCommits || *a == dropsButCommits || *a == errsButCommits || (*a == rejectsFirst || *a == liesFirst) && !first || *a == liesSecond && !second {
			f.add(tx)
		}
		if *a == commitsAnother {
			f.add(f.other)
		}
		switch *a {
		case badGateway:
			w.WriteHeader(http.StatusBadGateway)
			return
		case dropsButCommits:
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				conn.Close()
			}
			return
		case errsButCommits, errs:
			fmt.Fprint(w, `{"error":{"code":-32603,"message":"Internal error","data":"error on broadcastTxCommit: tx already exists in cache"}}`)
			return
		}
		height++
		code, reason := 0, "refused"
		if *a >= rejectsButCommits && *a != liesFirst && *a != liesSecond && (*a != rejectsFirst || first) {
			code = 7
		}
		if *a == rejectsDaily {
			reason = fold.ErrDaily.Error()
		}
		fmt.Fprintf(w, `{"result":{"check_tx":{"code":%d,"log":%q},"tx_result":{"code":0},"height":"%d"}}`, code, reason, height)
	}))
	key, err := sh.e.private(signer)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := sh.e.public(signer)
	if err != nil {
		t.Fatal(err)
	}
	g := sh.ledger().Genesis()
	cert, err := anchortls.New(&key, pub.ID(), []byte(g.ChainID), time.Now(), time.Now().Add(time.Hour), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

const grantCmd = "grant -as root -subject a -label a -caps grant:t1 -limit 1 -term 1d"

func TestChainTimeIsChecked(t *testing.T) {
	s := newShell(t, "a")
	f := s.asChain(t, chainJSON(nowhere, nowhere+"2"))
	f.err = fmt.Errorf("%w: no anchor answered", ErrUnreachable)
	s.e.Pulse = func(*ledger.Ledger) (uint64, error) { return 0, ErrNoPulse }
	if _, err := s.exec("op " + grantCmd); !errors.Is(err, ErrNoPulse) {
		t.Fatalf("no pulse: %v", err)
	}
	s.e.Pulse = func(l *ledger.Ledger) (uint64, error) { return l.Time() + 5, nil }
	if out, err := s.exec("op " + grantCmd); err != nil || !strings.Contains(out, "chain not reachable") || !strings.Contains(out, "queued") {
		t.Fatalf("a current chain: %v\n%s", err, out)
	}
}

func TestFollowFailsClosed(t *testing.T) {
	s := newShell(t)
	f := s.asChain(t, chainJSON(nowhere, nowhere+"2"))
	f.err = ledger.ErrDiverged
	if _, err := s.exec("chain show"); !errors.Is(err, ledger.ErrDiverged) {
		t.Fatalf("a diverged chain was used: %v", err)
	}
	f.err = fmt.Errorf("%w: the witnesses disagree", ErrUnreachable)
	if out, err := s.exec("chain show"); err != nil || !strings.Contains(out, "not reachable") {
		t.Fatalf("an unconfirmed root: %v\n%s", err, out)
	}
	if c, err := s.e.chainConfig(); err != nil || c.TrustHeight != 0 {
		t.Fatalf("a root the follower did not confirm was saved: %+v %v", c, err)
	}
	f.err = nil
	f.rootErr = errors.New("the next block is not signed by the anchors of the state")
	writeChain(t, s, chainJSON(nowhere, nowhere+"2"))
	if _, err := s.exec("chain show"); err == nil || errors.Is(err, ErrUnreachable) {
		t.Fatalf("a bad trust root was used: %v", err)
	}
	if c, err := s.e.chainConfig(); err != nil || c.TrustHeight != 0 {
		t.Fatalf("a refused trust root was saved: %+v %v", c, err)
	}
	s.e.Chain = nil
	if _, err := s.exec("chain show"); !errors.Is(err, errNoFollower) {
		t.Fatalf("a build without a follower: %v", err)
	}
}

func TestTrustRoot(t *testing.T) {
	s := newShell(t)
	f := s.asChain(t, chainJSON(nowhere, nowhere+"2"))
	out := s.run("chain sync")
	if f.roots != 1 || !strings.Contains(out, "trusting block 1") || !strings.Contains(out, "verified head 3:07") {
		t.Fatalf("the first sync: %d roots\n%s", f.roots, out)
	}
	c, err := s.e.chainConfig()
	if err != nil || c.TrustHeight != 1 || c.TrustHash != hex.EncodeToString([]byte{1})+strings.Repeat("00", 31) {
		t.Fatalf("the trust root was not saved: %+v %v", c, err)
	}
	s.run("chain sync")
	last := f.links[len(f.links)-1]
	if f.roots != 1 || last.TrustHeight != 1 || last.TrustHash != [32]byte{1} || last.TrustPeriod != 600*time.Second ||
		last.Head != filepath.Join(s.e.Config.Chain(), headFile) || len(last.RPC) != 2 || last.TLS == nil {
		t.Fatalf("the second sync: %d roots, link %+v", f.roots, last)
	}
	if err := os.WriteFile(last.Head, []byte{1}, 0o600); err != nil {
		t.Fatal(err)
	}
	hash := strings.Repeat("ab", 32)
	for _, bad := range []string{"0:" + hash, "5", "5:" + hash[2:], "x:" + hash, "5:" + hash + "00"} {
		if _, err := s.exec("chain trust " + bad); !errors.Is(err, ErrValue) {
			t.Fatalf("chain trust %s: %v", bad, err)
		}
	}
	s.run("chain trust 5:" + hash)
	if _, err := os.Stat(last.Head); err != nil {
		t.Fatalf("the saved head, which binds the home to the block it was built under, was removed: %v", err)
	}
	s.run("chain sync")
	last = f.links[len(f.links)-1]
	if f.roots != 1 || last.TrustHeight != 5 || last.TrustHash[0] != 0xab {
		t.Fatalf("after chain trust: %d roots, %+v", f.roots, last)
	}
	l, err := s.e.ledger()
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Tick(6, l.Time()+1); err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"5", "6"} {
		if _, err := s.exec("chain trust " + h + ":" + hash); !errors.Is(err, ErrValue) {
			t.Fatalf("a trusted block %s at or below the home's height 6: %v", h, err)
		}
	}
	s.run("chain trust 7:" + hash)
}

func TestChainConfigIsChecked(t *testing.T) {
	s := newShell(t)
	s.asChain(t, chainJSON(nowhere, nowhere+"2"))
	hash := strings.Repeat("ab", 32)
	for _, c := range []string{
		chainJSON(),
		chainJSON(nowhere, nowhere),
		chainJSON(nowhere, "http://127.0.0.1:2"),
		strings.Replace(chainJSON(nowhere, nowhere+"2"), "{", `{"trust_height": 3, `, 1),
		strings.Replace(chainJSON(nowhere, nowhere+"2"), "{", `{"trust_hash": "`+hash+`", `, 1),
		strings.Replace(chainJSON(nowhere, nowhere+"2"), "{", `{"trust_height": 3, "trust_hash": "abab", `, 1),
		strings.Replace(chainJSON(nowhere, nowhere+"2"), `"timeout_seconds": 2`, `"timeout_seconds": 1`, 1),
		strings.Replace(chainJSON(nowhere, nowhere+"2"), `"trust_period_seconds": 600`, `"trust_period_seconds": 0`, 1),
	} {
		writeChain(t, s, c)
		if _, err := s.exec("chain show"); err == nil {
			t.Fatalf("a bad chain.json was used: %s", c)
		}
	}
	writeChain(t, s, chainJSON(nowhere))
	if c, err := s.e.chainConfig(); err != nil || len(c.RPC) != 1 {
		t.Fatalf("one anchor: %+v %v", c, err)
	}
	writeChain(t, s, chainJSON(nowhere+"/"))
	if c, err := s.e.chainConfig(); err != nil || len(c.RPC) != 1 || c.RPC[0] != nowhere {
		t.Fatalf("an anchor with a trailing slash: %+v %v", c, err)
	}
}

func TestParseRPC(t *testing.T) {
	for _, c := range []struct {
		in   string
		want int
		err  error
	}{
		{"", 0, ErrValue},
		{nowhere, 1, nil},
		{nowhere + "," + nowhere + "2", 2, nil},
		{nowhere + "," + nowhere, 0, chain.ErrURL},
		{nowhere + "," + nowhere + "/", 0, chain.ErrURL},
		{nowhere + "/," + nowhere, 0, chain.ErrURL},
		{nowhere + "//", 0, chain.ErrURL},
		{"http://127.0.0.1:2", 0, chain.ErrURL},
	} {
		got, err := parseRPC(c.in)
		if !errors.Is(err, c.err) || err == nil && len(got) != c.want || c.err == nil && err != nil {
			t.Errorf("%q: %v %v", c.in, got, err)
		}
	}
}

func TestParseRPCNormalises(t *testing.T) {
	got, err := parseRPC(nowhere + "/," + nowhere + "2/")
	if err != nil || len(got) != 2 || got[0] != nowhere || got[1] != nowhere+"2" {
		t.Fatalf("%q %v", got, err)
	}
}

func TestChainInitTakesAnchors(t *testing.T) {
	s := newShell(t)
	genesisFile := filepath.Join(t.TempDir(), "genesis.json")
	g := s.ledger().Genesis()
	app, err := genesis.Marshal(&g)
	if err != nil {
		t.Fatal(err)
	}
	doc := fmt.Sprintf(`{"chain_id": %q, "app_state": %s}`, g.ChainID, app)
	if err := os.WriteFile(genesisFile, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(s.e.Config.Dev()); err != nil {
		t.Fatal(err)
	}
	for _, rpc := range []string{"=", " " + nowhere + "," + nowhere, " " + nowhere + ",http://127.0.0.1:2", " http://127.0.0.1:2"} {
		if _, err := s.exec("chain init -genesis " + genesisFile + " -rpc" + rpc); err == nil {
			t.Fatalf("chain init -rpc%s", rpc)
		}
	}
	if _, err := s.exec("chain init -genesis " + genesisFile + " -rpc " + nowhere + "," + nowhere + "2 -trust 5:ab"); !errors.Is(err, ErrValue) {
		t.Fatalf("a short trust hash: %v", err)
	}
	hash := strings.Repeat("cd", 32)
	s.run("chain init -genesis " + genesisFile + " -rpc " + nowhere + " -trust 9:" + hash)
	c, err := s.e.chainConfig()
	if err != nil || c.TrustHeight != 9 || c.TrustHash != hash || len(c.RPC) != 1 {
		t.Fatalf("chain.json: %+v %v", c, err)
	}
}

func TestSubmitTrustsOnlyTheVerifiedChain(t *testing.T) {
	for _, c := range []struct {
		name    string
		answer  answer
		applied bool
		says    string
	}{
		{"honest", commits, true, "root:1 applied in block 1"},
		{"lying", lies, false, "root:1 is not in the verified chain up to block 0; it stays queued"},
		{"rejected but committed", rejectsButCommits, true, "root:1 applied in block 1"},
		{"rejected", rejects, false, "root:1 rejected: refused"},
		{"over the daily limit", rejectsDaily, false, "the daily limit passes at 00:00 UTC; the drafts stay queued"},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newShell(t, "a")
			f := s.asChain(t, chainJSON(nowhere, nowhere+"2"))
			srv := rpcServerAs(t, s, "anchor", f, &c.answer)
			writeChain(t, s, chainJSON(nowhere, srv.URL))
			s.op(grantCmd, "root-key", "a")
			out := s.run("chain submit")
			if !strings.Contains(out, c.says) {
				t.Fatalf("submit:\n%s", out)
			}
			if c.answer == commits && f.need != 1 {
				t.Fatalf("followed to %d, want the block the anchor named", f.need)
			}
			q := s.run("queue")
			if strings.Contains(q, "root:1") == c.applied {
				t.Fatalf("queue after submit, applied %v:\n%s", c.applied, q)
			}
		})
	}
}

func TestSubmitRevokes(t *testing.T) {
	s := newShell(t, "a")
	f := s.asChain(t, chainJSON(nowhere, nowhere+"2"))
	a := commits
	srv := rpcServerAs(t, s, "anchor", f, &a)
	writeChain(t, s, chainJSON(srv.URL, nowhere))
	s.op(grantCmd, "root-key", "a")
	s.run("chain submit")
	a = lies
	for _, cmd := range []string{"revoke-era -as root -target root:1", "revoke-subject -as root -subject a"} {
		s.op(cmd, "root-key")
		out := s.run("chain submit")
		if !strings.Contains(out, "stays queued") || strings.Contains(out, " applied") {
			t.Fatalf("%s, the anchor lying:\n%s", cmd, out)
		}
	}
	if q := s.run("queue"); strings.Count(q, "root:revoke-") != 2 {
		t.Fatalf("lied Revokes left the queue:\n%s", q)
	}
	a = commits
	if out := s.run("chain submit"); strings.Count(out, " applied") != 2 {
		t.Fatalf("honest:\n%s", out)
	}
	if q := s.run("queue"); strings.Contains(q, "revoke-") {
		t.Fatalf("applied Revokes stay queued:\n%s", q)
	}
}

func TestRefusedOrLiedRevokeHoldsTheCounterDrafts(t *testing.T) {
	for _, c := range []struct {
		name   string
		answer answer
		says   string
	}{
		{"rejected", rejectsFirst, "rejected"},
		{"committed by a lie", liesFirst, "committed in block"},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newShell(t, "a", "b")
			f := s.asChain(t, chainJSON(nowhere, nowhere+"2"))
			a := commits
			srv := rpcServerAs(t, s, "anchor", f, &a)
			writeChain(t, s, chainJSON(srv.URL, nowhere))
			s.op(grantCmd, "root-key", "a")
			s.run("chain submit")
			s.op("revoke-era -as root -target root:1", "root-key")
			s.op("grant -as root -subject b -label b -caps grant:t1 -limit 1 -term 1d", "root-key", "b")
			f.mu.Lock()
			f.seen = nil
			f.mu.Unlock()
			a = c.answer
			out := s.run("chain submit")
			f.mu.Lock()
			sent := len(f.seen)
			f.mu.Unlock()
			if !strings.Contains(out, c.says) || !strings.Contains(out, "root:2 not sent: it waits for root:revoke-") || sent != 1 {
				t.Fatalf("%d sent, a Grant went out before the Revoke was in the verified chain:\n%s", sent, out)
			}
			a = commits
			if out := s.run("chain submit"); strings.Count(out, " applied") != 2 {
				t.Fatalf("the next submit:\n%s", out)
			}
		})
	}
}

func TestEveryRevokeOfTheSubmissionHoldsTheCounterDrafts(t *testing.T) {
	for _, c := range []struct {
		name   string
		answer answer
	}{{"the first Revoke lied about", liesFirst}, {"the second Revoke lied about", liesSecond}} {
		t.Run(c.name, func(t *testing.T) {
			s := newShell(t, "a", "b", "c")
			f := s.asChain(t, chainJSON(nowhere, nowhere+"2"))
			a := commits
			srv := rpcServerAs(t, s, "anchor", f, &a)
			writeChain(t, s, chainJSON(srv.URL, nowhere))
			s.op(grantCmd, "root-key", "a")
			s.op("grant -as root -subject c -label c -caps grant:t1 -limit 1 -term 30d", "root-key", "c")
			s.run("chain submit")
			s.op("revoke-era -as root -target root:1", "root-key")
			s.op("revoke-era -as root -target root:2", "root-key")
			s.op("grant -as root -subject b -label b -caps grant:t1 -limit 1 -term 30d", "root-key", "b")
			f.mu.Lock()
			f.seen = nil
			f.mu.Unlock()
			a = c.answer
			out := s.run("chain submit")
			f.mu.Lock()
			sent := len(f.seen)
			f.mu.Unlock()
			if sent != 2 || !strings.Contains(out, "root:3 not sent: it waits for root:revoke-") {
				t.Fatalf("%d sent, a Grant went out while a Revoke of the submission was not in the verified chain:\n%s", sent, out)
			}
		})
	}
}

func TestRevokeErrorDoesNotHoldCountersOnceVerified(t *testing.T) {
	s := newShell(t, "a", "b")
	f := s.asChain(t, chainJSON(nowhere, nowhere+"2"))
	a := commits
	srv := rpcServerAs(t, s, "anchor", f, &a)
	writeChain(t, s, chainJSON(srv.URL, nowhere))
	s.op(grantCmd, "root-key", "a")
	s.run("chain submit")
	s.op("revoke-era -as root -target root:1", "root-key")
	s.op("grant -as root -subject b -label b -caps grant:t1 -limit 1 -term 1d", "root-key", "b")
	a = errsButCommits
	if out := s.run("chain submit"); strings.Count(out, " applied") != 2 || strings.Contains(out, "not sent") {
		t.Fatalf("a Revoke the chain applied despite an error answer held the Grant:\n%s", out)
	}
}

func TestRevokePastItsNotAfterNamesItself(t *testing.T) {
	s := newShell(t, "a", "b")
	f := s.asChain(t, chainJSON(nowhere, nowhere+"2"))
	a := commits
	srv := rpcServerAs(t, s, "anchor", f, &a)
	writeChain(t, s, chainJSON(srv.URL, nowhere))
	s.op(grantCmd, "root-key", "a")
	s.run("chain submit")
	s.op("revoke-subject -as root -subject a", "root-key")
	f.blank, f.step = 1, 8*86400
	s.run("chain sync")
	s.op("grant -as root -subject b -label b -caps grant:t1 -limit 1 -term 30d", "root-key", "b")
	a = rejects
	if out := s.run("chain submit"); !strings.Contains(out, "which has expired (its NotAfter has passed): draft the Revoke again") {
		t.Fatalf("submit:\n%s", out)
	}
}

func TestRevokeOfAnExpiredEraLeavesTheQueue(t *testing.T) {
	s := newShell(t, "a")
	f := s.asChain(t, chainJSON(nowhere, nowhere+"2"))
	a := commits
	srv := rpcServerAs(t, s, "anchor", f, &a)
	writeChain(t, s, chainJSON(srv.URL, nowhere))
	s.op(grantCmd, "root-key", "a")
	s.run("chain submit")
	s.op("revoke-era -as root -target root:1", "root-key")
	a = rejects
	f.blank, f.step = 1, 2*86400
	out := s.run("chain submit")
	if !strings.Contains(out, "revokes an era that has expired") {
		t.Fatalf("submit:\n%s", out)
	}
	if q := s.run("queue"); strings.Contains(q, "revoke-") {
		t.Fatalf("the Revoke of an expired era stays queued:\n%s", q)
	}
}

func TestPinnedAnchorKey(t *testing.T) {
	s := newShell(t, "a")
	f := s.asChain(t, chainJSON(nowhere, nowhere+"2"))
	a := commits
	srv := rpcServerAs(t, s, "a", f, &a)
	writeChain(t, s, chainJSON(srv.URL, nowhere))
	s.op(grantCmd, "root-key", "a")
	if _, err := s.exec("chain submit"); !errors.Is(err, ErrUnreachable) || !strings.Contains(err.Error(), anchortls.ErrAnchor.Error()) {
		t.Fatalf("an anchor outside the state: %v", err)
	}
	pub, err := s.e.public("a")
	if err != nil {
		t.Fatal(err)
	}
	keys, err := json.Marshal([]genesis.Key{genesis.KeyOf(pub)})
	if err != nil {
		t.Fatal(err)
	}
	writeChain(t, s, strings.Replace(chainJSON(srv.URL, nowhere), "{", `{"anchor_keys": `+string(keys)+`, `, 1))
	if out := s.run("chain submit"); !strings.Contains(out, "root:1 applied in block 1") {
		t.Fatalf("a pinned anchor was not reached:\n%s", out)
	}
}

func TestOpeningTheChainTakesAPulse(t *testing.T) {
	s := newShell(t)
	s.asChain(t, chainJSON(nowhere, nowhere+"2"))
	var at uint64
	s.e.Pulse = func(l *ledger.Ledger) (uint64, error) { at = l.Time() + 777; return at, nil }
	if _, err := s.exec("chain show"); err != nil {
		t.Fatal(err)
	}
	if at == 0 || s.e.chainNow != at {
		t.Fatalf("the chain was used without a pulse: %d %d", at, s.e.chainNow)
	}
	s.e.Pulse = func(*ledger.Ledger) (uint64, error) { return 0, ErrNoPulse }
	if out, err := s.exec("chain show"); err != nil || !strings.Contains(out, "until a pulse") {
		t.Fatalf("no pulse: %v\n%s", err, out)
	}
}

func TestEntryAnchors(t *testing.T) {
	srv := genesis.Key{Alg: "ed25519", Public: strings.Repeat("11", 32)}
	for _, c := range []struct {
		name string
		e    entryConfig
		want []bundle.Anchor
		ok   bool
	}{
		{"the first format", entryConfig{URL: "https://10.0.0.1:26658", Relay: "10.0.0.1:26662", Server: srv, Endpoint: "192.0.2.1:51820"},
			[]bundle.Anchor{{URL: "https://10.0.0.1:26658", Relay: "10.0.0.1:26662"}}, true},
		{"a list", entryConfig{Anchors: []bundle.Anchor{{URL: "https://10.0.0.1:26658"}, {URL: "https://10.0.0.2:26658", Relay: "10.0.0.2:26662"}}, Server: srv, Endpoint: "192.0.2.1:51820"},
			[]bundle.Anchor{{URL: "https://10.0.0.1:26658"}, {URL: "https://10.0.0.2:26658", Relay: "10.0.0.2:26662"}}, true},
		{"both", entryConfig{Anchors: []bundle.Anchor{{URL: "https://10.0.0.1:26658"}}, URL: "https://10.0.0.2:26658", Server: srv, Endpoint: "192.0.2.1:51820"}, nil, false},
		{"none", entryConfig{Server: srv, Endpoint: "192.0.2.1:51820"}, nil, false},
		{"the first format with a name, read but not checked strictly", entryConfig{URL: "https://anchor.example:26658", Server: srv, Endpoint: "192.0.2.1:51820"},
			[]bundle.Anchor{{URL: "https://anchor.example:26658"}}, true},
		{"a relay by name", entryConfig{Anchors: []bundle.Anchor{{URL: "https://10.0.0.1:26658", Relay: "relay.example:26662"}}, Server: srv, Endpoint: "192.0.2.1:51820"}, nil, false},
	} {
		err := c.e.valid()
		if (err == nil) != c.ok || c.ok && !reflect.DeepEqual(c.e.anchors(), c.want) {
			t.Errorf("%s: %v %+v", c.name, err, c.e.anchors())
		}
	}
}

func TestSubmitDropsWhatTheChainApplied(t *testing.T) {
	s := newShell(t, "a", "b")
	f := s.asChain(t, chainJSON(nowhere, nowhere+"2"))
	a := commits
	srv := rpcServerAs(t, s, "anchor", f, &a)
	writeChain(t, s, chainJSON(srv.URL, nowhere))
	s.op(grantCmd, "root-key", "a")
	s.op("grant -as root -subject b -label b -caps grant:t1 -limit 1 -term 1d", "root-key", "b")
	s.run("chain submit")
	a = dropsButCommits
	s.op("revoke-subject -as root -subject a", "root-key")
	if out, err := s.exec("chain submit"); !errors.Is(err, ErrUnreachable) || strings.Contains(out, " applied") {
		t.Fatalf("a dropped connection, err %v:\n%s", err, out)
	}
	for range 2 {
		if q := s.run("queue"); !strings.Contains(q, "root:revoke-") {
			t.Fatalf("listing the queue dropped the Revoke:\n%s", q)
		}
	}
	a = errs
	s.op("revoke-subject -as root -subject b", "root-key")
	out := s.run("chain submit")
	for _, want := range []string{"is already applied on the chain; dropped from the queue", "checking the chain", "stays queued"} {
		if !strings.Contains(out, want) {
			t.Fatalf("submit lacks %q:\n%s", want, out)
		}
	}
	a = commits
	out = s.run("chain submit")
	if !strings.Contains(out, "applied") {
		t.Fatalf("the second Revoke did not go out:\n%s", out)
	}
	if q := s.run("queue"); strings.Contains(q, "revoke-") {
		t.Fatalf("Revokes stay queued:\n%s", q)
	}
}

func TestSubmitGoesOnAfterAnAnsweredError(t *testing.T) {
	s := newShell(t, "a", "b")
	f := s.asChain(t, chainJSON(nowhere, nowhere+"2"))
	a := commits
	srv := rpcServerAs(t, s, "anchor", f, &a)
	writeChain(t, s, chainJSON(srv.URL, nowhere))
	s.op(grantCmd, "root-key", "a")
	s.op("grant -as root -subject b -label b -caps grant:t1 -limit 1 -term 1d", "root-key", "b")
	s.run("chain submit")
	s.op("revoke-subject -as root -subject a", "root-key")
	s.op("revoke-subject -as root -subject b", "root-key")
	a = errsButCommits
	out := s.run("chain submit")
	if strings.Count(out, " applied") != 2 || strings.Contains(out, "not reachable") {
		t.Fatalf("answered errors with the Revokes committed:\n%s", out)
	}
	if q := s.run("queue"); strings.Contains(q, "revoke-") {
		t.Fatalf("applied Revokes stay queued:\n%s", q)
	}
}

func TestSubmitDropsACounterThisOpTook(t *testing.T) {
	s := newShell(t, "a")
	f := s.asChain(t, chainJSON(nowhere, nowhere+"2"))
	a := dropsButCommits
	srv := rpcServerAs(t, s, "anchor", f, &a)
	writeChain(t, s, chainJSON(srv.URL, nowhere))
	s.op(grantCmd, "root-key", "a")
	if _, err := s.exec("chain submit"); !errors.Is(err, ErrUnreachable) {
		t.Fatalf("a dropped connection: %v", err)
	}
	a = commits
	s.op("revoke-era -as root -target root:1", "root-key")
	for range 2 {
		if q := s.run("queue"); !strings.Contains(q, "root:1 is already applied in block 1; the next submit drops it") {
			t.Fatalf("listing:\n%s", q)
		}
	}
	out := s.run("chain submit")
	if !strings.Contains(out, "root:1 is already applied in block 1; dropped from the queue") || !strings.Contains(out, "applied") {
		t.Fatalf("submit:\n%s", out)
	}
	if q := s.run("queue"); strings.Contains(q, "root:1") || strings.Contains(q, "revoke-") {
		t.Fatalf("queue:\n%s", q)
	}
}

func TestSubmitKeepsADraftWhoseCounterAnotherOpTook(t *testing.T) {
	s := newShell(t, "a", "b")
	f := s.asChain(t, chainJSON(nowhere, nowhere+"2"))
	a := lies
	srv := rpcServerAs(t, s, "anchor", f, &a)
	writeChain(t, s, chainJSON(srv.URL, nowhere))
	s.op(grantCmd, "root-key", "a")
	s.run("chain submit")
	other := f.seen[len(f.seen)-1]
	s.run("queue drop root:1")
	s.op("grant -as root -subject b -label b -caps grant:t1 -limit 1 -term 1d", "root-key", "b")
	f.other = other
	a = commitsAnother
	out := s.run("chain submit")
	if strings.Contains(out, " applied") || !strings.Contains(out, "stays queued") {
		t.Fatalf("another op at the counter counted as this draft:\n%s", out)
	}
	for range 2 {
		if q := s.run("queue"); !strings.Contains(q, "root:1 is stale") {
			t.Fatalf("the draft is not named stale:\n%s", q)
		}
		if out := s.run("chain submit"); !strings.Contains(out, "root:1 is stale") || strings.Contains(out, "dropped") {
			t.Fatalf("submit:\n%s", out)
		}
	}
}

func TestSubmitHoldsCountersAfterAnUnknownOutcome(t *testing.T) {
	s := newShell(t, "a", "b")
	f := s.asChain(t, chainJSON(nowhere, nowhere+"2"))
	a := commits
	srv := rpcServerAs(t, s, "anchor", f, &a)
	writeChain(t, s, chainJSON(srv.URL, nowhere))
	s.op(grantCmd, "root-key", "a")
	s.run("chain submit")
	s.op("revoke-subject -as root -subject a", "root-key")
	s.op("grant -as root -subject b -label b -caps grant:t1 -limit 1 -term 1d", "root-key", "b")
	a = badGateway
	sent := len(f.seen)
	out := s.run("chain submit")
	if !strings.Contains(out, "root:2 not sent: it waits for root:revoke-") || len(f.seen) != sent+1 {
		t.Fatalf("a counter draft went out after an unknown outcome (%d sent):\n%s", len(f.seen)-sent, out)
	}
	a = commits
	if out := s.run("chain submit"); strings.Count(out, " applied") != 2 {
		t.Fatalf("after the anchor recovered:\n%s", out)
	}
}

func TestSubmitHoldsCountersAfterAnUnknownCounterOutcome(t *testing.T) {
	s := newShell(t, "a", "b")
	f := s.asChain(t, chainJSON(nowhere, nowhere+"2"))
	a := badGateway
	srv := rpcServerAs(t, s, "anchor", f, &a)
	writeChain(t, s, chainJSON(srv.URL, nowhere))
	s.op(grantCmd, "root-key", "a")
	s.op("grant -as root -subject b -label b -caps grant:t1 -limit 1 -term 1d", "root-key", "b")
	out := s.run("chain submit")
	f.mu.Lock()
	sent := len(f.seen)
	f.mu.Unlock()
	if !strings.Contains(out, "root:2 not sent: the outcome of root:1 is not known yet") || sent != 1 {
		t.Fatalf("a counter draft went out after an unknown outcome (%d sent):\n%s", sent, out)
	}
}

var errUnmarked = errors.New("a failure the follower did not mark")

func TestChainInitFromASnapshot(t *testing.T) {
	hash := strings.Repeat("cd", 32)
	for _, c := range []struct {
		name     string
		trust    string
		bootAt   uint64
		bootErr  error
		stranger bool
		boots    int
		says     string
		refused  error
	}{
		{"no trusted block", "", 0, nil, false, 0, "chain ", nil},
		{"the trusted block is the first", " -trust 1:" + hash, 0, nil, false, 0, "chain ", nil},
		{"a snapshot below the trusted block", " -trust 9:" + hash, 7, nil, false, 1, "from the snapshot at block 7", nil},
		{"no snapshot", " -trust 9:" + hash, 0, nil, false, 1, "replaying from the genesis", nil},
		{"the chain does not lead to the trusted block", " -trust 9:" + hash, 0, fmt.Errorf("%w: another block", ErrBootRefused), false, 1, "", ErrBootRefused},
		{"the anchors are busy", " -trust 9:" + hash, 0, fmt.Errorf("%w: 429", ErrBootBusy), false, 1, "", ErrBootBusy},
		{"no start from a snapshot", " -trust 9:" + hash, 0, fmt.Errorf("%w: another block", ErrBootFailed), false, 1, "", ErrBootFailed},
		{"an unmarked failure", " -trust 9:" + hash, 0, errUnmarked, false, 1, "", errUnmarked},
		{"a source that is no anchor of the chain", " -trust 9:" + hash, 7, nil, true, 1, "", errBootSource},
	} {
		s := newShell(t)
		genesisFile := filepath.Join(t.TempDir(), "genesis.json")
		g := s.ledger().Genesis()
		app, err := genesis.Marshal(&g)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(genesisFile, []byte(fmt.Sprintf(`{"chain_id": %q, "app_state": %s}`, g.ChainID, app)), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.RemoveAll(s.e.Config.Dev()); err != nil {
			t.Fatal(err)
		}
		f := &fakeChain{bootAt: c.bootAt, bootErr: c.bootErr, bootStranger: c.stranger}
		s.e.Chain = f
		if c.refused != nil {
			_, err := s.exec("chain init -genesis " + genesisFile + " -rpc " + nowhere + c.trust)
			if !errors.Is(err, c.refused) || errors.Is(err, errBootSource) && !strings.Contains(err.Error(), nowhere) {
				t.Fatalf("%s: %v", c.name, err)
			}
			if _, err := os.Stat(s.e.Config.Chain()); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("%s: a refused init left a home: %v", c.name, err)
			}
			continue
		}
		out := s.run("chain init -genesis " + genesisFile + " -rpc " + nowhere + c.trust)
		if f.boots != c.boots || !strings.Contains(out, c.says) {
			t.Fatalf("%s: %d boots:\n%s", c.name, f.boots, out)
		}
		if f.boots > 0 && (f.bootLink.TrustHeight != 9 || f.bootLink.TLS == nil || len(f.bootLink.RPC) != 1) {
			t.Fatalf("%s: link %+v", c.name, f.bootLink)
		}
		if _, err := s.e.chainConfig(); err != nil {
			t.Fatalf("%s: chain.json: %v", c.name, err)
		}
		if _, err := os.Stat(filepath.Join(s.e.Config.Chain(), ledger.GenesisFile)); err != nil {
			t.Fatalf("%s: no ledger: %v", c.name, err)
		}
	}
}

func TestChainInitTakesTheAnchorsAtTheTrustedBlock(t *testing.T) {
	hash := strings.Repeat("cd", 32)
	key := func() *sig.PrivateKey {
		k, err := sig.GenerateKey(sig.Ed25519, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return &k
	}
	old, now := key(), key()
	for _, c := range []struct {
		name    string
		genesis bool
		refused bool
	}{
		{"an anchor of the set at the trusted block", false, false},
		{"an anchor of the genesis only", true, true},
	} {
		s := newShell(t)
		genesisFile := filepath.Join(t.TempDir(), "genesis.json")
		g := s.ledger().Genesis()
		g.Anchors = []genesis.Anchor{{Validator: strings.Repeat("cd", 32), Freshness: genesis.KeyOf(opPub(old))}}
		app, err := genesis.Marshal(&g)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(genesisFile, []byte(fmt.Sprintf(`{"chain_id": %q, "app_state": %s}`, g.ChainID, app)), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.RemoveAll(s.e.Config.Dev()); err != nil {
			t.Fatal(err)
		}
		f := &fakeChain{bootAt: 7, bootSet: now, bootStranger: c.genesis, bootGenesis: old}
		s.e.Chain = f
		_, err = s.exec("chain init -genesis " + genesisFile + " -rpc " + nowhere + " -trust 9:" + hash)
		if c.refused != errors.Is(err, errBootSource) || !c.refused && err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
	}
}

func opPub(k *sig.PrivateKey) op.PubKey {
	p := k.Public()
	o, err := op.NewPubKey(p.Alg(), p.AppendBytes(nil))
	if err != nil {
		panic(err)
	}
	return o
}

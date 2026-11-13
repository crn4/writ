package cli

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/crn4/writ/ledger"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crn4/writ/delegation"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/sig"
)

func (s *shell) devToChain(t *testing.T) *fakeChain {
	t.Helper()
	if err := os.CopyFS(s.e.Config.Chain(), os.DirFS(s.e.Config.Dev())); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(s.e.Config.Dev()); err != nil {
		t.Fatal(err)
	}
	writeChain(t, s, chainJSON(nowhere, nowhere+"2"))
	f := &fakeChain{root: Head{Height: 1, Hash: [32]byte{1}}}
	s.e.Chain = f
	return f
}

func memberKeyArg(t *testing.T) string {
	t.Helper()
	k, err := sig.GenerateKey(sig.Ed25519, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := k.Public()
	return "ed25519:" + hex.EncodeToString(p.AppendBytes(nil))
}

func lastLine(out string) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	return lines[len(lines)-1]
}

func TestPoolDelegate(t *testing.T) {
	s := newShell(t, "a", "u", "ci", "ci2", "n1")
	s.grant("root", "", "a", poolCaps, 4, "6d")
	s.grant("root", "", "u", "rule:t1/*,enroll:t1/*", 4, "6d")
	s.block("dev block")
	s.do("pool add ci -as a -era root:1 -owner t1 -tags t1/ci -members 3", "a", "ci")
	s.enroll("u", "root:2", "n1", "t1", "")
	s.block("dev block")
	member := memberKeyArg(t)
	wgHex := strings.Repeat("5a", 32)
	wg64 := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x5a}, 32))
	if _, err := s.exec("pool delegate ci -member " + member + " -wg " + wgHex); err == nil || !strings.Contains(err.Error(), "follow a chain") {
		t.Fatalf("a delegation on the dev chain: %v", err)
	}

	s.devToChain(t)
	l := s.ledger()
	headTime := l.Time()
	ciPub, err := s.e.public("ci")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args, label string
		life        uint64
	}{
		{"-wg " + wgHex, "", 2 * 3600},
		{"-wg " + wg64 + " -for 24h -label ci-job#7/main", "ci-job#7/main", 24 * 3600},
		{"-wg " + wg64 + " -for 90s", "", 90},
	} {
		out := s.run("pool delegate ci -member " + member + " " + tc.args)
		raw, err := base64.StdEncoding.DecodeString(lastLine(out))
		if err != nil {
			t.Fatalf("%s: %v\n%s", tc.args, err, out)
		}
		var d delegation.Delegation
		if err := d.Decode(raw); err != nil {
			t.Fatalf("%s: %v", tc.args, err)
		}
		if err := d.Verify(); err != nil {
			t.Fatalf("%s: %v", tc.args, err)
		}
		want, _ := memberKey(member)
		head := l.Height() + 3
		if string(d.ChainID) != string(l.State().ChainID()) || d.Pool.ID() != ciPub.ID() || d.Member.ID() != want.ID() ||
			d.WireGuard != [32]byte(bytes.Repeat([]byte{0x5a}, 32)) || d.NotAfter != headTime+tc.life ||
			d.TrustHeight != head || d.TrustHash != [32]byte{7} || string(d.Label) != tc.label {
			t.Fatalf("%s: %+v", tc.args, d)
		}
		if !strings.Contains(out, fmt.Sprintf("trusting block %d:%x", head, [32]byte{7})) {
			t.Fatalf("%s: no head in\n%s", tc.args, out)
		}
	}
	file := filepath.Join(t.TempDir(), "d.cbor")
	out := s.run("pool delegate ci -member " + member + " -wg " + wgHex + " -out " + file)
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var d delegation.Delegation
	if err := d.Decode(raw); err != nil || d.Verify() != nil {
		t.Fatalf("the file: %v\n%s", err, out)
	}
	if strings.Contains(out, base64.StdEncoding.EncodeToString(raw)) {
		t.Fatal("the delegation went to the output as well as to the file")
	}

	n1, err := s.e.public("n1")
	if err != nil {
		t.Fatal(err)
	}
	n1Key := genesis.AlgName(n1.Alg) + ":" + hex.EncodeToString(n1.Bytes)
	ciKey := genesis.AlgName(ciPub.Alg) + ":" + hex.EncodeToString(ciPub.Bytes)
	for _, tc := range []struct{ cmd, says string }{
		{"pool delegate u -member " + member + " -wg " + wgHex, "not the key of a pool in force"},
		{"pool delegate n1 -member " + member + " -wg " + wgHex, "not the key of a pool in force"},
		{"pool delegate ci2 -member " + member + " -wg " + wgHex, "not the key of a pool in force"},
		{"pool delegate ci -member " + n1Key + " -wg " + wgHex, "already a key of the state"},
		{"pool delegate ci -member " + ciKey + " -wg " + wgHex, "already a key of the state"},
		{"pool delegate ci -member " + member + " -wg " + fmt.Sprintf("%064x", 1), "already a key of the state"},
		{"pool delegate ci -member " + member + " -wg " + wgHex + " -for 24h1s", "invalid value"},
		{"pool delegate ci -member " + member + " -wg " + wgHex + " -for 25h", "between 1s and 24h"},
		{"pool delegate ci -member " + member + " -wg " + wgHex + " -for 0s", "between 1s and 24h"},
		{"pool delegate ci -member " + member + " -wg " + wgHex + " -label " + strings.Repeat("x", 65), "printable ASCII"},
		{"pool delegate ci -member " + member + " -wg " + wgHex[2:], "WireGuard key"},
		{"pool delegate ci -member " + member + " -wg " + wg64[4:], "WireGuard key"},
		{"pool delegate ci -member " + member + " -wg " + strings.Repeat("00", 32), "out of range"},
		{"pool delegate ci -member ci -wg " + wgHex, "ALG:HEX"},
		{"pool delegate ci -member ed25519:00 -wg " + wgHex, "member key"},
		{"pool delegate ci -wg " + wgHex, "member key"},
		{"pool delegate nobody -member " + member + " -wg " + wgHex, "nobody"},
		{"pool delegate ci -member " + member + " -wg " + wgHex + " extra", "unexpected"},
	} {
		if out, err := s.exec(tc.cmd); err == nil || !strings.Contains(err.Error(), tc.says) {
			t.Fatalf("%s: %v\n%s", tc.cmd, err, out)
		}
	}

	s.e.Pulse = func(*ledger.Ledger) (uint64, error) { return 0, ErrNoPulse }
	if _, err := s.exec("pool delegate ci -member " + member + " -wg " + wgHex); !errors.Is(err, ErrNoPulse) {
		t.Fatalf("no pulse: %v", err)
	}
}

func TestPoolDelegateRetired(t *testing.T) {
	s := newShell(t, "a", "ci")
	s.grant("root", "", "a", poolCaps, 4, "6d")
	s.block("dev block")
	s.do("pool add ci -as a -era root:1 -owner t1 -members 1", "a", "ci")
	s.block("dev block")
	s.do("pool retire ci -as ci", "ci")
	s.block("dev block")
	s.devToChain(t)
	if _, err := s.exec("pool delegate ci -member " + memberKeyArg(t) + " -wg " + strings.Repeat("5a", 32)); err == nil ||
		!strings.Contains(err.Error(), "not the key of a pool in force") {
		t.Fatalf("a retired pool: %v", err)
	}
}

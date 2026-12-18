//go:build linux || darwin

package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/join"
	"github.com/crn4/writ/agent/join/jointest"
	"github.com/crn4/writ/agent/keys"
	"github.com/crn4/writ/agent/run"
	"github.com/crn4/writ/bundle"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/internal/osfile"
	"github.com/crn4/writ/invite"
	"github.com/crn4/writ/invite/mailbox"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
)

func joinKey(t *testing.T) op.PubKey {
	t.Helper()
	k, err := sig.GenerateKey(sig.Ed25519, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := k.Public()
	o, err := op.NewPubKey(p.Alg(), p.AppendBytes(nil))
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func joinOffer(t *testing.T, anchor op.PubKey, relay string) *invite.Offer {
	t.Helper()
	g := genesis.Genesis{ChainID: "writ-test", Time: uint64(time.Now().Unix()), Params: params.Default(), Threshold: 1,
		RootKeys: []genesis.Key{genesis.KeyOf(joinKey(t))},
		Anchors:  []genesis.Anchor{{Validator: hex.EncodeToString(joinKey(t).Bytes), Freshness: genesis.KeyOf(anchor)}}}
	g.Params.NetworkPrefix = params.ULA{0xfd, 1, 2, 3, 4, 5}
	gj, err := genesis.Marshal(&g)
	if err != nil {
		t.Fatal(err)
	}
	srv := joinKey(t)
	raw, err := bundle.Marshal(&bundle.Bundle{Version: bundle.Version, Network: "writ", Genesis: gj,
		Anchors: []bundle.Anchor{{URL: "https://192.0.2.1:26658", Relay: relay}, {URL: "https://192.0.2.2:26658"}}, AnchorKeys: []genesis.Key{genesis.KeyOf(anchor)},
		TrustHeight: 42, TrustHash: strings.Repeat("ab", 32),
		Server: bundle.Server{Node: genesis.KeyOf(srv), Endpoint: "192.0.2.7:51820",
			Address: netip.AddrFrom16(dataplane.Address(g.Params.NetworkPrefix, srv.Bytes)).String(), Name: "server.infra.writ.internal"}})
	if err != nil {
		t.Fatal(err)
	}
	n, err := bundle.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return &invite.Offer{Bundle: raw, Network: n}
}

func joinTree(t *testing.T) *joinSetup {
	t.Helper()
	base := t.TempDir()
	for _, d := range []string{"etc", "lib", "run"} {
		if err := os.Mkdir(filepath.Join(base, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	me := uint32(os.Getuid())
	s := &joinSetup{config: filepath.Join(base, "etc", "writ", "agent.json"), dir: filepath.Join(base, "lib", "writ-agent"), user: "writ", name: "box",
		uid: me + 1, gid: uint32(os.Getgid()), root: me, runBase: filepath.Join(base, "run")}
	if err := s.paths(); err != nil {
		t.Fatal(err)
	}
	k, err := keys.Generate(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s.k = k
	s.t = invite.Ticket{ChainID: []byte("writ-test"), URL: "https://192.0.2.1:26658", Anchor: joinKey(t), Expires: uint64(time.Now().Add(time.Minute).Unix())}
	rand.Read(s.t.Host[:])
	return s
}

func TestJoinUsesAnInvitationOnce(t *testing.T) {
	s := joinTree(t)
	if err := s.check(); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := join.MarkUsed(s.used, s.t, now); err != nil {
		t.Fatal(err)
	}
	if err := join.MarkUsed(s.used, s.t, now); !errors.Is(err, join.ErrUsed) {
		t.Fatalf("a second join on the same invitation: %v", err)
	}
	first := s.t
	rand.Read(s.t.Host[:])
	if err := join.MarkUsed(s.used, s.t, now); err != nil {
		t.Fatalf("another invitation: %v", err)
	}
	s.t = first
	if err := join.MarkUsed(s.used, s.t, time.Unix(int64(first.Expires), 0)); err != nil {
		t.Fatalf("after its expiry: %v", err)
	}
	b, _ := os.ReadFile(s.used)
	if n := strings.Count(string(b), "\n"); n != 1 {
		t.Fatalf("%d entries kept:\n%s", n, b)
	}
	info, err := os.Stat(s.used)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", info.Mode(), err)
	}
}

func TestJoinKeepsAtMostSomeInvitations(t *testing.T) {
	s := joinTree(t)
	if err := s.check(); err != nil {
		t.Fatal(err)
	}
	for range join.MaxUsed + 5 {
		rand.Read(s.t.Host[:])
		if err := join.MarkUsed(s.used, s.t, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	if err := join.MarkUsed(s.used, s.t, time.Now()); !errors.Is(err, join.ErrUsed) {
		t.Fatalf("the newest invitation is forgotten: %v", err)
	}
	b, _ := os.ReadFile(s.used)
	if n := strings.Count(string(b), "\n"); n != join.MaxUsed {
		t.Fatalf("%d entries", n)
	}
}

func TestJoinRefusesAnExistingSetup(t *testing.T) {
	for _, c := range []struct {
		name string
		edit func(*joinSetup)
	}{
		{"config", func(s *joinSetup) { os.MkdirAll(filepath.Dir(s.config), 0o755); os.WriteFile(s.config, nil, 0o644) }},
		{"genesis", func(s *joinSetup) { os.MkdirAll(filepath.Dir(s.genesis), 0o755); os.WriteFile(s.genesis, nil, 0o644) }},
		{"dir", func(s *joinSetup) { os.Mkdir(s.dir, 0o700) }},
		{"dir as a link", func(s *joinSetup) { os.Symlink(t.TempDir(), s.dir) }},
		{"config dir open to others", func(s *joinSetup) {
			os.MkdirAll(filepath.Dir(s.config), 0o777)
			os.Chmod(filepath.Dir(s.config), 0o777)
		}},
		{"parent of dir open to others", func(s *joinSetup) { os.Chmod(filepath.Dir(s.dir), 0o777) }},
		{"the agent's user is the owner", func(s *joinSetup) { s.uid = s.root }},
		{"run directory open to others", func(s *joinSetup) { os.Mkdir(filepath.Dir(s.used), 0o777); os.Chmod(filepath.Dir(s.used), 0o777) }},
		{"run directory as a link", func(s *joinSetup) { os.Symlink(t.TempDir(), filepath.Dir(s.used)) }},
		{"config dir as a link", func(s *joinSetup) { os.Symlink(t.TempDir(), filepath.Dir(s.config)) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := joinTree(t)
			c.edit(s)
			if err := s.check(); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestJoinSave(t *testing.T) {
	s := joinTree(t)
	if err := s.check(); err != nil {
		t.Fatal(err)
	}
	s.uid = s.root
	o := joinOffer(t, s.t.Anchor, "192.0.2.1:26662")
	if err := s.save(o); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(s.config)
	if err != nil {
		t.Fatal(err)
	}
	a := cfg.Anchors[0]
	if len(cfg.Anchors) != 2 || cfg.Anchors[1].URL != "https://192.0.2.2:26658" || cfg.Anchors[1].Reflect != "192.0.2.2:26658" || cfg.Anchors[1].Key != nil || cfg.Anchors[1].Relay != "" {
		t.Fatalf("the second anchor: %+v", cfg.Anchors)
	}
	if cfg.Dir != s.dir || cfg.Genesis != s.genesis || cfg.User != "writ" || a.URL != o.Network.Anchors[0].URL || a.Reflect != "192.0.2.1:26658" || a.Relay != "192.0.2.1:26662" ||
		a.Key == nil || cfg.Light.TrustHeight != 42 || cfg.Light.TrustHash != strings.Repeat("ab", 32) || cfg.Control.Socket != filepath.Join(s.dir, "control.sock") || cfg.Endpoints.RelayPort != 26662 {
		t.Fatalf("%+v", cfg)
	}
	if p, err := a.Key.PubKey(); err != nil || p.Alg != s.t.Anchor.Alg || string(p.Bytes) != string(s.t.Anchor.Bytes) {
		t.Fatalf("anchor key %v", err)
	}
	g, err := run.Genesis(s.genesis)
	if err != nil || g.ChainID != "writ-test" {
		t.Fatalf("genesis %v", err)
	}
	k, err := keys.Load(filepath.Join(s.dir, "agent.key"))
	if err != nil || k.WireGuardPublic() != s.k.WireGuardPublic() {
		t.Fatalf("keys %v", err)
	}
	for p, mode := range map[string]os.FileMode{s.config: 0o644, s.genesis: 0o644, s.dir: 0o700 | os.ModeDir, filepath.Join(s.dir, "agent.key"): 0o600} {
		if info, err := os.Lstat(p); err != nil || info.Mode() != mode {
			t.Fatalf("%s: %v %v", p, info.Mode(), err)
		}
	}
	if err := owned(s.config, s.root); err != nil {
		t.Fatal(err)
	}
	s.undo()
	for _, p := range []string{s.config, s.genesis, s.dir} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s left: %v", p, err)
		}
	}
	if _, err := os.Stat(filepath.Dir(s.used)); err != nil {
		t.Fatal("the run directory went with the setup")
	}
}

func TestJoinSaveNoRelay(t *testing.T) {
	s := joinTree(t)
	if err := s.check(); err != nil {
		t.Fatal(err)
	}
	s.uid = s.root
	if err := s.save(joinOffer(t, s.t.Anchor, "")); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(s.config)
	if err != nil || cfg.Anchors[0].Relay != "" || cfg.Endpoints.RelayPort != 0 {
		t.Fatalf("%+v %v", cfg.Anchors, err)
	}
}

func TestJoinSaveFailureLeavesNothing(t *testing.T) {
	s := joinTree(t)
	if err := s.check(); err != nil {
		t.Fatal(err)
	}
	s.uid = s.root
	os.MkdirAll(filepath.Dir(s.config), 0o755)
	os.WriteFile(s.config, []byte("{}"), 0o644)
	if err := s.save(joinOffer(t, s.t.Anchor, "")); err == nil {
		t.Fatal("wrote over an existing config")
	}
	if b, _ := os.ReadFile(s.config); string(b) != "{}" {
		t.Fatalf("config changed: %s", b)
	}
	s.undo()
	for _, p := range []string{s.genesis, s.dir} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s left: %v", p, err)
		}
	}
	if _, err := os.Stat(s.config); err != nil {
		t.Fatal("removed a config join did not write")
	}
}

func TestJoinFlags(t *testing.T) {
	for _, args := range [][]string{{}, {"-name", "Bad Name"}, {"-name", "box", "extra"}, {"-name", strings.Repeat("a", 64)},
		{"-name", "box", "-dir", "lib"}, {"-name", "box", "-config", "agent.json"},
		{"-name", "box", "-config", "/etc/writ/genesis.json"}, {"-name", "box", "-dir", "/etc/writ", "-config", "/etc/writ/agent.json"},
		{"-name", "box", "-dir", "/var/lib/w", "-config", "/var/lib/w/agent.json"},
		{"-name", "box", "-dir", "/etc/writ/agent.json", "-config", "/etc/writ/agent.json"},
		{"-name", "box", "-dir", "/etc/writ/genesis.json", "-config", "/etc/writ/agent.json"}} {
		if err := joinCmd(args, strings.NewReader(""), new(strings.Builder)); err == nil || errors.Is(err, errJoinRoot) {
			t.Fatalf("%q: %v", args, err)
		}
	}
}

type closedBox struct {
	t    *testing.T
	s    *joinSetup
	puts int
}

func (b *closedBox) Put(_ context.Context, p *invite.Put) error {
	b.puts++
	id := b.s.t.Mailbox()
	if raw, _ := os.ReadFile(b.s.used); !strings.Contains(string(raw), hex.EncodeToString(id[:])) {
		b.t.Error("the request left before the invitation was marked")
	}
	return mailbox.ErrGone
}

func (b *closedBox) Get(context.Context, *invite.Slot) ([]byte, error) { return nil, mailbox.ErrGone }

func joinTicket(t *testing.T, s *joinSetup, url string, life time.Duration) string {
	t.Helper()
	tk := s.t
	tk.URL = url
	tk.Expires = uint64(time.Now().Add(life).Unix())
	rand.Read(tk.Host[:])
	return tk.String() + "\n"
}

func TestJoinRun(t *testing.T) {
	s := joinTree(t)
	b := &closedBox{t: t, s: s}
	open := func(invite.Ticket) (join.Box, error) { return b, nil }
	line := joinTicket(t, s, "https://192.0.2.1:26658", time.Minute)
	if err := s.run(strings.NewReader(line), io.Discard, open); !errors.Is(err, join.ErrStopped) || b.puts != 1 {
		t.Fatalf("%v after %d puts", err, b.puts)
	}
	for _, p := range []string{s.config, s.genesis, s.dir} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s: %v", p, err)
		}
	}
	if err := s.run(strings.NewReader(line), io.Discard, open); !errors.Is(err, join.ErrUsed) || b.puts != 1 {
		t.Fatalf("the same invitation again: %v after %d puts", err, b.puts)
	}
	for name, c := range map[string]struct {
		url  string
		life time.Duration
		want error
	}{
		"expired":          {"https://192.0.2.1:26658", -time.Second, invite.ErrExpiry},
		"too far":          {"https://192.0.2.1:26658", invite.Lifetime + 2*time.Minute, invite.ErrExpiry},
		"a host name":      {"https://anchor.example:26658", time.Minute, config.ErrInvalid},
		"a shared address": {"https://100.64.0.1:26658", time.Minute, config.ErrInvalid},
	} {
		if err := s.run(strings.NewReader(joinTicket(t, s, c.url, c.life)), io.Discard, open); !errors.Is(err, c.want) || b.puts != 1 {
			t.Fatalf("%s: %v after %d puts", name, err, b.puts)
		}
	}
	unlock, err := osfile.Lock(s.used + ".lock")
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if err := s.run(strings.NewReader(joinTicket(t, s, "https://192.0.2.1:26658", time.Minute)), io.Discard, open); err == nil || b.puts != 1 {
		t.Fatalf("a second join at once: %v", err)
	}
}

func TestJoinKeepsFilesUnlessTheDeviceDidNotSign(t *testing.T) {
	for err, keep := range map[error]bool{
		nil: true, join.ErrUnknown: true, errors.Join(join.ErrUnknown, mailbox.ErrGone): true,
		join.ErrRefused: true, join.ErrCancelled: false, errors.Join(join.ErrStopped, invite.ErrCode): false,
	} {
		if keepFiles(err) != keep {
			t.Fatalf("%v: keep %v", err, !keep)
		}
	}
}

func TestJoinRecordsInvitationsBelowTheRunDirectory(t *testing.T) {
	s := &joinSetup{config: "/etc/writ/agent.json", dir: "/var/lib/writ-agent", runBase: config.RunDir}
	if err := s.paths(); err != nil || s.used != config.RunDir+"writ-agent/writ-agent.invitations" || s.genesis != "/etc/writ/genesis.json" {
		t.Fatalf("%s %s %v", s.used, s.genesis, err)
	}
}

func TestJoinEnroll(t *testing.T) {
	added := &invite.Notice{Outcome: invite.Added, Height: 9}
	for _, c := range []struct {
		name string
		o    jointest.Owner
		want error
		keep bool
	}{
		{"added", jointest.Owner{Notice: added}, nil, true},
		{"refused", jointest.Owner{Notice: &invite.Notice{Outcome: invite.Refused}}, join.ErrRefused, true},
		{"no notice", jointest.Owner{Gone: true}, join.ErrUnknown, true},
		{"a garbled notice", jointest.Owner{Garble: true}, join.ErrUnknown, true},
		{"cancelled", jointest.Owner{Notice: &invite.Notice{Outcome: invite.Cancelled}}, join.ErrCancelled, false},
		{"wrong code", jointest.Owner{Confirm: func(c string) string {
			if c[0] == '0' {
				return "1" + c[1:]
			}
			return "0" + c[1:]
		}, Notice: added}, invite.ErrCode, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := joinTree(t)
			if err := s.check(); err != nil {
				t.Fatal(err)
			}
			s.uid = s.root
			r := jointest.Play(t, c.o, func(tk invite.Ticket, b *jointest.Box, in *bufio.Reader, out io.Writer) (uint64, error) {
				s.t = tk
				return 0, s.enroll(in, out, b)
			})
			if !errors.Is(r.Err, c.want) || c.want == nil && r.Err != nil {
				t.Fatalf("%v\n%s", r.Err, r.Out)
			}
			for _, p := range []string{s.config, s.genesis, s.dir} {
				if _, err := os.Lstat(p); (err == nil) != c.keep {
					t.Fatalf("%s: %v, keep %v", p, err, c.keep)
				}
			}
			if !c.keep {
				return
			}
			k, err := keys.Load(filepath.Join(s.dir, "agent.key"))
			if err != nil {
				t.Fatal(err)
			}
			if p := k.NodePublic(); p.Alg != r.Request.Node.Alg || string(p.Bytes) != string(r.Request.Node.Bytes) || k.WireGuardPublic() != r.Request.WireGuard {
				t.Fatal("the saved keys are not the enrolled keys")
			}
			if _, err := config.Load(s.config); err != nil {
				t.Fatal(err)
			}
		})
	}
}

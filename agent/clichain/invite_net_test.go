package clichain_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crn4/writ/agent/join"
	"github.com/crn4/writ/agent/keys"
	"github.com/crn4/writ/agent/mobile"
	"github.com/crn4/writ/anchor/anchortest"
	"github.com/crn4/writ/bundle"
	"github.com/crn4/writ/cli"
	"github.com/crn4/writ/cli/config"
	"github.com/crn4/writ/invite"
	"github.com/crn4/writ/invite/mailbox"
	"github.com/crn4/writ/keyfile"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

type syncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type session struct {
	t       *testing.T
	out     syncBuffer
	in      *io.PipeWriter
	done    chan error
	prompts atomic.Int32
	json    bool
}

func (o *operator) invite(t *testing.T, flags string, lifetime uint64) *session {
	return o.inviteAt(t, flags, lifetime, 0)
}

func (o *operator) inviteAt(t *testing.T, flags string, lifetime, ahead uint64) *session {
	return o.inviteThen(t, flags, lifetime, ahead, func() {})
}

func (o *operator) inviteThen(t *testing.T, flags string, lifetime, ahead uint64, prompted func()) *session {
	s := &session{t: t, done: make(chan error, 1), json: slices.Contains(strings.Fields(flags), "-json")}
	pr, pw := io.Pipe()
	s.in = pw
	e := *o.e
	e.Config.Invite = lifetime
	e.Out, e.In = &s.out, pr
	e.Prompt = func(string) ([]byte, error) {
		s.prompts.Add(1)
		prompted()
		return []byte("pw"), nil
	}
	e.Now = func() uint64 { return o.e.Now() + ahead }
	go func() { s.done <- cli.Run(&e, strings.Fields("invite "+flags)) }()
	t.Cleanup(func() {
		select {
		case err := <-s.done:
			s.done <- err
		case <-time.After(time.Duration(lifetime+60) * time.Second):
			t.Errorf("invite still running %d s after its test", lifetime+60)
		}
	})
	return s
}

func (s *session) await(re *regexp.Regexp) []string {
	s.t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if m := re.FindStringSubmatch(s.out.String()); m != nil {
			return m
		}
		select {
		case err := <-s.done:
			s.done <- err
			if m := re.FindStringSubmatch(s.out.String()); m != nil {
				return m
			}
			s.t.Fatalf("invite ended with %v before %s:\n%s", err, re, s.out.String())
		case <-time.After(100 * time.Millisecond):
		}
	}
	s.t.Fatalf("no %s:\n%s", re, s.out.String())
	return nil
}

func (s *session) end() error {
	s.t.Helper()
	select {
	case err := <-s.done:
		s.done <- err
		return err
	case <-time.After(60 * time.Second):
		s.t.Fatalf("invite does not end:\n%s", s.out.String())
	}
	return nil
}

func (s *session) typeLine(line string) {
	go fmt.Fprintln(s.in, line)
}

var (
	ticketLine  = regexp.MustCompile(`(?m)^(writ1:\S+)$`)
	confirmLine = regexp.MustCompile(`type this code into the device: (\d{6})`)
	codePrompt  = regexp.MustCompile(`the code on the device`)
	jsonTicket  = regexp.MustCompile(`"event":"ticket","ticket":"(writ1:[^"]+)"`)
	jsonCode    = regexp.MustCompile(`(?m)^\{"event":"code"\}$`)
	jsonConfirm = regexp.MustCompile(`"event":"confirm","code":"(\d{6})"`)
)

type device struct {
	t    *testing.T
	node sig.PrivateKey
	g    *invite.Guest
	box  *mailbox.Client
	mb   invite.Mailbox
	ctx  context.Context
}

func newDevice(t *testing.T, s *session, name string, node *sig.PrivateKey) *device {
	t.Helper()
	tl := ticketLine
	if s.json {
		tl = jsonTicket
	}
	tk, err := invite.ParseTicket(s.await(tl)[1])
	if err != nil {
		t.Fatal(err)
	}
	d := &device{t: t, mb: tk.Mailbox(), ctx: context.Background()}
	if node != nil {
		d.node = *node
	} else if d.node, err = sig.GenerateKey(sig.Ed25519, rand.Reader); err != nil {
		t.Fatal(err)
	}
	pk := d.node.Public()
	pub, err := op.NewPubKey(pk.Alg(), pk.AppendBytes(nil))
	if err != nil {
		t.Fatal(err)
	}
	req := invite.Request{Node: pub, Name: []byte(name), Platform: invite.IOS}
	rand.Read(req.WireGuard[:])
	g, hello, err := invite.NewGuest(tk, req, time.Now, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	d.g = g
	if d.box, err = mailbox.New(tk, 30*time.Second, time.Now); err != nil {
		t.Fatal(err)
	}
	if err := d.box.Put(d.ctx, &invite.Put{Slot: invite.Slot{Mailbox: d.mb, Side: invite.GuestSide}, Payload: hello}); err != nil {
		t.Fatal(err)
	}
	return d
}

func (d *device) get(i uint8) ([]byte, error) {
	ctx, cancel := context.WithTimeout(d.ctx, 30*time.Second)
	defer cancel()
	return d.box.Get(ctx, &invite.Slot{Mailbox: d.mb, Side: invite.HostSide, Index: i})
}

func (d *device) offer() string {
	d.t.Helper()
	a, err := d.get(0)
	if err != nil {
		d.t.Fatal(err)
	}
	if err := d.g.Offer(a); err != nil {
		d.t.Fatal(err)
	}
	return d.g.Code()
}

func (d *device) sign(confirm string) invite.Offer {
	d.t.Helper()
	offer, err := d.g.Confirm(confirm)
	if err != nil {
		d.t.Fatal(err)
	}
	s, err := d.g.Sign(&d.node, rand.Reader)
	if err != nil {
		d.t.Fatal(err)
	}
	if err := d.box.Put(d.ctx, &invite.Put{Slot: invite.Slot{Mailbox: d.mb, Side: invite.GuestSide, Index: 1}, Payload: s}); err != nil {
		d.t.Fatal(err)
	}
	return offer
}

func (d *device) notice() invite.Notice {
	d.t.Helper()
	m, err := d.get(1)
	if err != nil {
		d.t.Fatal(err)
	}
	n, err := d.g.Notice(m)
	if err != nil {
		d.t.Fatal(err)
	}
	return n
}

func (d *device) gone(i uint8) {
	d.t.Helper()
	if _, err := d.get(i); !errors.Is(err, mailbox.ErrGone) {
		d.t.Fatalf("slot %d: %v, want the box closed", i, err)
	}
}

func wrongCode(c string) string {
	var n int
	fmt.Sscanf(c, "%d", &n)
	return fmt.Sprintf("%06d", (n+1)%1000000)
}

type joiner struct {
	t     *testing.T
	out   syncBuffer
	in    *io.PipeWriter
	saved *invite.Offer
	done  chan error
	h     uint64
}

var deviceCode = regexp.MustCompile(`tell the owner this code: (\d{6})`)

func agentJoin(t *testing.T, s *session, name string) *joiner {
	t.Helper()
	tk, err := invite.ParseTicket(s.await(ticketLine)[1])
	if err != nil {
		t.Fatal(err)
	}
	k, err := keys.Generate(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	box, err := mailbox.New(tk, 30*time.Second, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	pr, pw := io.Pipe()
	j := &joiner{t: t, in: pw, done: make(chan error, 1)}
	run := &join.Join{Ticket: tk, Request: invite.Request{Node: k.NodePublic(), WireGuard: k.WireGuardPublic(), Name: []byte(name), Platform: invite.Linux},
		Key: &k.Node, Box: box, Codes: join.Terminal(bufio.NewReader(pr), &j.out), Out: &j.out, Now: time.Now, Rand: rand.Reader,
		Save: func(o *invite.Offer) error { j.saved = o; return nil }}
	go func() {
		var err error
		j.h, err = run.Run(context.Background())
		box.Release()
		j.done <- err
	}()
	return j
}

func (j *joiner) code() string {
	j.t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if m := deviceCode.FindStringSubmatch(j.out.String()); m != nil {
			return m[1]
		}
		time.Sleep(50 * time.Millisecond)
	}
	j.t.Fatalf("the device shows no code:\n%s", j.out.String())
	return ""
}

func (j *joiner) end() error {
	j.t.Helper()
	select {
	case err := <-j.done:
		return err
	case <-time.After(120 * time.Second):
		j.t.Fatalf("join does not end:\n%s", j.out.String())
	}
	return nil
}

func TestInviteOnChain(t *testing.T) {
	if testing.Short() {
		t.Skip("runs CometBFT nodes")
	}
	o := newOperator(t, "root-key", "a", "srv", "b")
	c := anchortest.NewRooted(t, anchorBin, 1, o.rootKey())
	c.WaitHeight(0, 2)
	o.run("chain init -genesis " + genesisFile(c.TN.Home(0)) + " -rpc " + c.URL(0))
	o.op("grant -as root -subject a -label a -caps enroll-own:t1/*,enroll:t1/* -limit 8 -term 6d", "root-key", "a")
	o.submit("root:1")
	o.op(fmt.Sprintf("enroll -as a -era root:1 -node srv -wg %s -name srv -area t1 -tags t1", o.wgKey()), "a", "srv")
	o.submit("a:1")
	pkg := filepath.Join(t.TempDir(), "network.json")
	o.run("chain bundle -server a:1 -endpoint 127.0.0.1:51820 -out " + pkg)
	flags := "-tags t1"
	raw, err := os.ReadFile(pkg)
	if err != nil {
		t.Fatal(err)
	}
	made, err := bundle.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	c.WaitHeight(0, int64(made.TrustHeight)+2)

	t.Run("added", func(t *testing.T) {
		s := o.invite(t, flags, 240)
		d := newDevice(t, s, "phone", nil)
		code := d.offer()
		s.await(codePrompt)
		s.typeLine(code)
		offer := d.sign(s.await(confirmLine)[1])
		if n := d.notice(); n.Outcome != invite.Added || n.Height == 0 {
			t.Fatalf("notice %+v", n)
		}
		net := offer.Network
		if net.TrustHeight <= made.TrustHeight || !bytes.Equal(net.TrustHash[:], c.BlockHash(0, int64(net.TrustHeight))) {
			t.Fatalf("the device trusts block %d (%x), the package file block %d", net.TrustHeight, net.TrustHash, made.TrustHeight)
		}
		if net.ServerName != made.ServerName || net.Server.ID() != made.Server.ID() || !net.HasURL(c.URL(0)) {
			t.Fatalf("the device's server %s %x at %s", net.ServerName, net.Server.ID(), net.URLs())
		}
		if err := s.end(); err != nil {
			t.Fatalf("%v\n%s", err, s.out.String())
		}
		if n := s.prompts.Load(); n != 1 {
			t.Fatalf("the passphrase was asked %d times", n)
		}
		if out := o.run("chain show"); !strings.Contains(out, "node a:2.0 phone in force") {
			t.Fatalf("the phone is not in force:\n%s", out)
		}
	})

	t.Run("added, as JSON", func(t *testing.T) {
		s := o.invite(t, flags+" -json", 240)
		d := newDevice(t, s, "tablet", nil)
		code := d.offer()
		s.await(jsonCode)
		s.typeLine(code)
		d.sign(s.await(jsonConfirm)[1])
		if n := d.notice(); n.Outcome != invite.Added {
			t.Fatalf("notice %+v", n)
		}
		if err := s.end(); err != nil {
			t.Fatalf("%v\n%s", err, s.out.String())
		}
		var events []string
		var request, added map[string]any
		for _, line := range strings.Split(strings.TrimSpace(s.out.String()), "\n") {
			var ev map[string]any
			if err := json.Unmarshal([]byte(line), &ev); err != nil {
				t.Fatalf("not a JSON line %q:\n%s", line, s.out.String())
			}
			name, _ := ev["event"].(string)
			events = append(events, name)
			switch name {
			case "request":
				request = ev
			case "added":
				added = ev
			}
		}
		if !slices.Equal(events, []string{"start", "passphrase", "ticket", "request", "code", "confirm", "signed", "added"}) {
			t.Fatalf("events %q", events)
		}
		if request["name"] != "tablet" || request["platform"] != "ios" || request["personal"] != true || request["new_ipv4"] != true ||
			!strings.HasPrefix(request["ipv4"].(string), "100.") || !strings.Contains(request["op"].(string), "tablet") {
			t.Fatalf("request %v", request)
		}
		ref, _ := added["ref"].(string)
		if added["name"] != "tablet" || ref == "" || added["node"] != ref+".0" || added["block"].(float64) == 0 {
			t.Fatalf("added %v", added)
		}
		if out := o.run("chain show"); !strings.Contains(out, "node "+ref+".0 tablet in force") {
			t.Fatalf("the tablet is not in force:\n%s", out)
		}
	})

	t.Run("agent join", func(t *testing.T) {
		s := o.invite(t, flags, 240)
		j := agentJoin(t, s, "box")
		code := j.code()
		s.await(codePrompt)
		s.typeLine(code)
		go fmt.Fprintln(j.in, s.await(confirmLine)[1])
		if err := j.end(); err != nil || j.h == 0 {
			t.Fatalf("height %d, %v\n%s", j.h, err, j.out.String())
		}
		if err := s.end(); err != nil {
			t.Fatalf("%v\n%s", err, s.out.String())
		}
		net := j.saved.Network
		if net.TrustHeight <= made.TrustHeight || !bytes.Equal(net.TrustHash[:], c.BlockHash(0, int64(net.TrustHeight))) || !net.HasURL(c.URL(0)) {
			t.Fatalf("the device trusts block %d (%x) at %s", net.TrustHeight, net.TrustHash, net.URLs())
		}
		if out := o.run("chain show"); !strings.Contains(out, " box in force") {
			t.Fatalf("the device is not in force:\n%s", out)
		}
	})

	t.Run("phone join", func(t *testing.T) {
		s := o.invite(t, flags, 240)
		tk := s.await(ticketLine)[1]
		raw, err := mobile.Generate()
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		j, code, err := mobile.JoinStart(context.Background(), dir, tk, raw, "phone7", invite.Android)
		if err != nil {
			t.Fatal(err)
		}
		s.await(codePrompt)
		s.typeLine(code)
		res, err := j.Confirm(s.await(confirmLine)[1])
		if err != nil || res.Outcome != "added" || res.Height == 0 {
			t.Fatalf("%+v %v", res, err)
		}
		if err := s.end(); err != nil {
			t.Fatalf("%v\n%s", err, s.out.String())
		}
		if out := s.out.String(); !strings.Contains(out, "device phone7 (android) asks to join") || strings.Contains(out, "for a server, cancel") {
			t.Fatalf("the owner's view of an Android phone:\n%s", out)
		}
		pkg, err := os.ReadFile(filepath.Join(dir, mobile.PackageFile))
		if err != nil {
			t.Fatal(err)
		}
		if n, err := bundle.Parse(pkg); err != nil || !n.HasURL(c.URL(0)) || n.TrustHeight <= made.TrustHeight {
			t.Fatalf("the phone's package: %v", err)
		}
		if out := o.run("chain show"); !strings.Contains(out, " phone7 in force") {
			t.Fatalf("the phone is not in force:\n%s", out)
		}
	})

	t.Run("agent join, wrong code on the device", func(t *testing.T) {
		s := o.invite(t, flags, 20)
		j := agentJoin(t, s, "box2")
		code := j.code()
		s.await(codePrompt)
		s.typeLine(code)
		go fmt.Fprintln(j.in, wrongCode(s.await(confirmLine)[1]))
		if err := j.end(); !errors.Is(err, join.ErrStopped) || !errors.Is(err, invite.ErrCode) || j.saved != nil {
			t.Fatalf("%v saved %v\n%s", err, j.saved != nil, j.out.String())
		}
		if err := s.end(); !errors.Is(err, invite.ErrExpired) {
			t.Fatalf("%v\n%s", err, s.out.String())
		}
		if out := o.run("chain show"); strings.Contains(out, "box2") {
			t.Fatalf("a device that did not sign is in the chain:\n%s", out)
		}
	})

	srvKey := func() *sig.PrivateKey {
		b, err := keyfile.Read(filepath.Join(o.e.Config.Keys(), "srv.key"))
		if err != nil {
			t.Fatal(err)
		}
		k, err := keyfile.Open(b, []byte("pw"))
		if err != nil {
			t.Fatal(err)
		}
		return &k
	}()
	for _, tc := range []struct {
		name, flags, device string
		node                *sig.PrivateKey
	}{
		{"name taken", flags, "phone", nil},
		{"node key in use", flags, "other", srvKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := o.invite(t, tc.flags, 240)
			d := newDevice(t, s, tc.device, tc.node)
			err := s.end()
			if err == nil || !strings.Contains(err.Error(), "would refuse") {
				t.Fatalf("%v\n%s", err, s.out.String())
			}
			d.gone(0)
		})
	}

	for name, f := range map[string]string{
		"unknown era":            "-as a -era root:7",
		"area without the right": "-as a -area t2",
	} {
		t.Run(name, func(t *testing.T) {
			s := o.invite(t, f, 240)
			err := s.end()
			if err == nil || !strings.Contains(err.Error(), "would refuse an Enroll by a") && !strings.Contains(err.Error(), "not an era of a") || strings.Contains(s.out.String(), "writ1:") || s.prompts.Load() != 0 {
				t.Fatalf("%v\n%s", err, s.out.String())
			}
		})
	}

	t.Run("clock ahead of the anchor", func(t *testing.T) {
		s := o.inviteAt(t, flags, 240, 90)
		err := s.end()
		if err == nil || !strings.Contains(err.Error(), "ahead of the chain") || strings.Contains(s.out.String(), "writ1:") || s.prompts.Load() != 0 {
			t.Fatalf("%v\n%s", err, s.out.String())
		}
	})

	t.Run("wrong code", func(t *testing.T) {
		s := o.invite(t, flags, 240)
		d := newDevice(t, s, "phone4", nil)
		code := d.offer()
		s.await(codePrompt)
		s.typeLine(wrongCode(code))
		if err := s.end(); !errors.Is(err, invite.ErrCode) {
			t.Fatalf("%v\n%s", err, s.out.String())
		}
		if n := d.notice(); n.Outcome != invite.Cancelled {
			t.Fatalf("notice %+v", n)
		}
	})

	t.Run("cancel", func(t *testing.T) {
		s := o.invite(t, flags, 240)
		d := newDevice(t, s, "phone5", nil)
		d.offer()
		s.await(codePrompt)
		if _, err := o.exec("chain show"); err == nil || !strings.Contains(err.Error(), "another writ command") {
			t.Fatalf("a second command in the same home: %v", err)
		}
		s.typeLine("")
		if err := s.end(); !errors.Is(err, cli.ErrCancelled) {
			t.Fatalf("%v\n%s", err, s.out.String())
		}
		if n := d.notice(); n.Outcome != invite.Cancelled {
			t.Fatalf("notice %+v", n)
		}
	})

	t.Run("no device", func(t *testing.T) {
		start := time.Now()
		s := o.invite(t, flags, 10)
		s.await(ticketLine)
		if err := s.end(); !errors.Is(err, invite.ErrExpired) || time.Since(start) > 30*time.Second {
			t.Fatalf("%v after %v\n%s", err, time.Since(start), s.out.String())
		}
	})

	t.Run("era ends within the Enroll's life", func(t *testing.T) {
		o.op("grant -as root -subject b -label b -caps enroll-own:t1/* -limit 2 -term 20s", "root-key", "b")
		o.submit("root:2")
		s := o.invite(t, "-as b -era root:2", 240)
		if err := s.end(); err == nil || !strings.Contains(err.Error(), "before an Enroll made now would expire") || strings.Contains(s.out.String(), "writ1:") || s.prompts.Load() != 0 {
			t.Fatalf("%v\n%s", err, s.out.String())
		}
	})

	t.Run("the network changed before the signature", func(t *testing.T) {
		s := o.invite(t, flags, 240)
		s.await(ticketLine)
		d := newDevice(t, s, "phone8", nil)
		if _, err := d.get(0); err != nil {
			t.Fatalf("%v: %v\n%s", err, s.end(), s.out.String())
		}
		code := d.offer()
		s.await(codePrompt)
		other := o.clone(t)
		other.op(fmt.Sprintf("enroll -as a -era root:1 -node srv2 -wg %s -name srv2 -area t1", other.wgKey()), "a", "srv2")
		other.submit()
		s.typeLine(code)
		d.sign(s.await(confirmLine)[1])
		if n := d.notice(); n.Outcome != invite.Cancelled {
			t.Fatalf("notice %+v", n)
		}
		if err := s.end(); err == nil || !strings.Contains(err.Error(), "would refuse") {
			t.Fatalf("%v\n%s", err, s.out.String())
		}
	})

	t.Run("a signed Revoke queued", func(t *testing.T) {
		o.dropRevokesAfter(t)
		o.op("revoke-subject -as root -subject a", "root-key")
		s := o.invite(t, flags, 10)
		err := s.end()
		if err == nil || !strings.Contains(err.Error(), "send it first with writ chain submit") || s.prompts.Load() != 0 {
			t.Fatalf("%v\n%s", err, s.out.String())
		}
	})

	t.Run("a signed Revoke queued before the signature", func(t *testing.T) {
		other := o.clone(t)
		other.op("revoke-subject -as root -subject a", "root-key")
		drafts, err := filepath.Glob(filepath.Join(other.e.Config.Queue(), "root", "revoke-*"))
		if err != nil || len(drafts) != 1 {
			t.Fatalf("queued Revokes %q: %v", drafts, err)
		}
		raw, err := os.ReadFile(drafts[0])
		if err != nil {
			t.Fatal(err)
		}
		o.dropRevokesAfter(t)
		s := o.invite(t, flags, 240)
		d := newDevice(t, s, "phone9", nil)
		code := d.offer()
		s.await(codePrompt)
		dir := filepath.Join(o.e.Config.Queue(), "root")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, filepath.Base(drafts[0])), raw, 0o600); err != nil {
			t.Fatal(err)
		}
		s.typeLine(code)
		d.sign(s.await(confirmLine)[1])
		n := d.notice()
		err = s.end()
		if n.Outcome != invite.Cancelled || err == nil || !strings.Contains(err.Error(), "send it first with writ chain submit") {
			t.Fatalf("notice %+v, %v\n%s", n, err, s.out.String())
		}
		if out := o.run("chain show"); strings.Contains(out, "phone9") {
			t.Fatalf("a refused invitation left a node:\n%s", out)
		}
	})

	t.Run("queued operations", func(t *testing.T) {
		o.run(fmt.Sprintf("op enroll -as a -era root:1 -node %s -wg %s -name later -area t1", "srv", o.wgKey()))
		s := o.invite(t, flags, 240)
		if err := s.end(); err == nil || !strings.Contains(err.Error(), "queued operations") || s.prompts.Load() != 0 {
			t.Fatalf("%v\n%s", err, s.out.String())
		}
		if out := o.run("chain show"); strings.Contains(out, "phone4") || strings.Contains(out, "phone5") || strings.Contains(out, "phone6") {
			t.Fatalf("a refused invitation left a node:\n%s", out)
		}
	})
}

func (o *operator) dropRevokesAfter(t *testing.T) {
	t.Cleanup(func() {
		files, _ := filepath.Glob(filepath.Join(o.e.Config.Queue(), "root", "revoke-*"))
		for _, f := range files {
			if err := os.Remove(f); err != nil {
				t.Error(err)
			}
		}
	})
}

func (o *operator) clone(t *testing.T) *operator {
	t.Helper()
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS(o.e.Config.Home)); err != nil {
		t.Fatal(err)
	}
	keys, _ := filepath.Glob(filepath.Join(dir, "keys", "*"))
	for _, k := range keys {
		if err := os.Chmod(k, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c := config.Default(dir)
	c.KDF = o.e.Config.KDF
	n := &operator{t: t, wg: 1000}
	e := *o.e
	e.Config, e.Out = c, &n.out
	n.e = &e
	n.run("key new srv2")
	return n
}

func TestInviteWithTheFirstAnchorDown(t *testing.T) {
	if testing.Short() {
		t.Skip("runs CometBFT nodes")
	}
	o := newOperator(t, "root-key", "a", "srv")
	c := anchortest.NewRooted(t, anchorBin, 4, o.rootKey())
	c.WaitHeight(0, 2)
	o.run("chain init -genesis " + genesisFile(c.TN.Home(0)) + " -rpc " + urls(&c.TN, 0, 1, 2, 3))
	o.op("grant -as root -subject a -label a -caps enroll-own:t1/*,enroll:t1/* -limit 8 -term 6d", "root-key", "a")
	o.submit("root:1")
	o.op(fmt.Sprintf("enroll -as a -era root:1 -node srv -wg %s -name srv -area t1 -tags t1", o.wgKey()), "a", "srv")
	o.submit("a:1")
	o.run("chain bundle -server a:1 -endpoint 127.0.0.1:51820 -out " + filepath.Join(t.TempDir(), "network.json"))

	for _, tc := range []struct {
		name     string
		device   string
		before   func()
		prompted func()
	}{
		{name: "down after the probe", device: "phone", before: func() {}, prompted: func() { c.Kill(0) }},
		{name: "down before the probe", device: "tablet", before: func() { c.Kill(0) }, prompted: func() {}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.before()
			s := o.inviteThen(t, "-tags t1", 240, 0, tc.prompted)
			tk, err := invite.ParseTicket(s.await(ticketLine)[1])
			if err != nil {
				t.Fatal(err)
			}
			out := s.out.String()
			if tk.URL == c.URL(0) || !slices.Contains([]string{c.URL(1), c.URL(2), c.URL(3)}, tk.URL) {
				t.Errorf("the mailbox is at %s, not at another anchor of the package than the one down %s\n%s", tk.URL, c.URL(0), out)
			}
			if !strings.Contains(out, "no mailbox at "+c.URL(0)+": ") {
				t.Errorf("the anchor down %s is not named\n%s", c.URL(0), out)
			}
			if tk.URL != c.URL(1) && !strings.Contains(out, "no mailbox at "+c.URL(1)+": ") {
				t.Errorf("the mailbox is at %s, past %s, the next anchor of the package, with no word of why\n%s", tk.URL, c.URL(1), out)
			}
			d := newDevice(t, s, tc.device, nil)
			code := d.offer()
			s.await(codePrompt)
			s.typeLine(code)
			offer := d.sign(s.await(confirmLine)[1])
			if n := d.notice(); n.Outcome != invite.Added {
				t.Fatalf("notice %+v", n)
			}
			if !offer.Network.HasURL(c.URL(0)) || len(offer.Network.URLs()) != 4 {
				t.Fatalf("the package names %s", offer.Network.URLs())
			}
			if err := s.end(); err != nil {
				t.Fatalf("%v\n%s", err, s.out.String())
			}
			if out := o.run("chain show"); !strings.Contains(out, "node a:") || !strings.Contains(out, tc.device+" in force") {
				t.Fatalf("the %s is not in force:\n%s", tc.device, out)
			}
		})
	}
}

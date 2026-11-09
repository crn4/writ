package cli

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	neturl "net/url"
	"os"
	"strings"
	"time"

	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/bundle"
	"github.com/crn4/writ/chain"
	"github.com/crn4/writ/draft"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/invite"
	"github.com/crn4/writ/invite/mailbox"
	"github.com/crn4/writ/keyfile"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/optext"
	"github.com/crn4/writ/qr"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/state"
	"github.com/crn4/writ/tint"
)

const (
	boxGrace    = 45
	behindGrace = 30
	submitGrace = 60
)

var (
	ErrCancelled = errors.New("invite: cancelled")
	ErrUnknown   = errors.New("invite: the outcome is unknown; check writ chain show")
	errNoPrompt  = errors.New("invite: the passphrase must be typed in a terminal")
	errNoInput   = errors.New("invite: no input for the device's code")
)

const inviteUsage = `writ invite -as NAME -era REF -bundle FILE (-personal | -area PATH) [-tags PATHS] [-ipv4 A]
`

type inviteFlags struct {
	as, era, file, area, tags, ipv4 string
	personal                        bool
}

func (e *Env) invite(args []string) error {
	fs := newFlags("invite")
	var f inviteFlags
	fs.StringVar(&f.as, "as", "", "your subject key name")
	fs.StringVar(&f.era, "era", "", "your era")
	fs.StringVar(&f.file, "bundle", "", "the network package from writ chain bundle")
	fs.StringVar(&f.area, "area", "", "area of a server device")
	fs.BoolVar(&f.personal, "personal", false, "a personal device of yours")
	fs.StringVar(&f.tags, "tags", "", "tags")
	fs.StringVar(&f.ipv4, "ipv4", "", "IPv4 address")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if f.as == "" || f.era == "" || f.file == "" || f.personal == (f.area != "") {
		fmt.Fprint(e.Out, inviteUsage)
		return ErrUsage
	}
	if !e.chainMode() {
		return errors.New("invite: no chain; run writ chain init")
	}
	if e.Prompt == nil {
		return errNoPrompt
	}
	if e.In == nil {
		return errNoInput
	}
	en, err := f.enroll()
	if err != nil {
		return err
	}
	eraRef, err := e.eraRef(f.era)
	if err != nil {
		return err
	}
	if !validName(f.as) {
		return ErrName
	}
	keyFile, err := keyfile.Read(e.keyPath(f.as))
	if err != nil {
		return fmt.Errorf("key %s: %w", f.as, err)
	}
	author, err := keyfile.Public(keyFile)
	if err != nil {
		return err
	}
	if f.personal {
		en.Owner = op.Owner{Personal: true, Subject: author.ID()}
	}
	r := &inviter{e: e, name: f.as, keyFile: keyFile, k: &sig.PrivateKey{}, author: author, era: eraRef, en: en}
	defer r.k.Wipe()
	return r.run(f.file)
}

func (f *inviteFlags) enroll() (op.Enroll, error) {
	var en op.Enroll
	var err error
	if en.Tags, err = parsePaths(f.tags); err != nil {
		return en, err
	}
	if f.area != "" {
		if en.Owner.Area, err = parsePath(f.area); err != nil {
			return en, err
		}
	}
	if f.ipv4 != "" {
		if en.IPv4, err = parseIPv4(f.ipv4); err != nil {
			return en, err
		}
		en.HasIPv4 = true
	}
	return en, nil
}

type inviter struct {
	e       *Env
	name    string
	keyFile []byte
	k       *sig.PrivateKey
	author  op.PubKey
	era     op.EraRef
	en      op.Enroll
	l       *ledger.Ledger
	until   time.Time
	life    uint64
	cfg     chainConfig
	box     *mailbox.Client
	slot    invite.Slot
	open    bool
}

func (r *inviter) now() time.Time { return time.Unix(int64(r.e.Now()), 0) }

func (r *inviter) check(head Head, file string) (uint64, []byte, *bundle.Network, error) {
	e, l := r.e, r.l
	if err := e.current(l); err != nil {
		return 0, nil, nil, err
	}
	s := l.State()
	if _, ok := s.KeyByID(r.author.ID()); !ok {
		return 0, nil, nil, errors.New("invite: the key is not a subject of this network")
	}
	last := e.last(s, r.author.ID())
	next, err := e.queue().Next(r.author.ID(), last)
	if err != nil {
		return 0, nil, nil, err
	}
	if next != last+1 {
		return 0, nil, nil, errors.New("invite: this key has queued operations; submit or drop them first")
	}
	ahead := int64((invite.Lifetime+time.Minute)/time.Second) - boxGrace - int64(e.Config.Invite)
	skew := int64(e.Now()) - int64(l.Time())
	if skew > ahead {
		return 0, nil, nil, fmt.Errorf("invite: this clock is %d s ahead of the chain; the anchor accepts an invitation only %d s ahead", skew, ahead)
	}
	if -skew > behindGrace {
		return 0, nil, nil, fmt.Errorf("invite: this clock is %d s behind the chain; the mailbox would close before the invitation ends", -skew)
	}
	r.life = e.Config.Invite + uint64(r.cfg.MaxLagSeconds) + 2*uint64(r.cfg.TimeoutSeconds) + submitGrace
	if s.Params().NotAfterWindow < r.life {
		return 0, nil, nil, errors.New("invite: the network's NotAfter window is shorter than an invitation")
	}
	if err := r.trial(last); err != nil {
		return 0, nil, nil, fmt.Errorf("invite: the network would refuse an Enroll by this key: %w", err)
	}
	raw, n, err := e.inviteBundle(l, head, &r.cfg, file)
	return last, raw, n, err
}

func (r *inviter) run(file string) error {
	e := r.e
	l, head, err := e.ledgerAt()
	if err != nil {
		return err
	}
	r.l = l
	if head.Height == 0 {
		return errors.New("invite: no verified head; the anchors are not reachable")
	}
	if r.cfg, err = e.chainConfig(); err != nil {
		return err
	}
	_, _, n, err := r.check(head, file)
	if err != nil {
		return err
	}
	tc, err := e.anchorTLS(l, &r.cfg)
	if err != nil {
		return err
	}
	timeout := time.Duration(r.cfg.TimeoutSeconds) * time.Second
	anchor, err := anchorAt(l.State(), r.cfg.AnchorKeys, n.URL, tc, timeout)
	if err != nil {
		return err
	}
	pass, err := e.Prompt(r.name)
	if err != nil {
		return err
	}
	*r.k, err = keyfile.Open(r.keyFile, pass)
	clear(pass)
	if err != nil {
		return err
	}
	if head, err = e.sync(l, 0); err != nil || head.Height == 0 {
		return errors.Join(err, errors.New("invite: no verified head after the passphrase"))
	}
	last, raw, again, err := r.check(head, file)
	if err != nil {
		return err
	}
	if again.URL != n.URL {
		return errors.New("invite: the package changed while the passphrase was typed")
	}
	s := l.State()
	h, err := invite.NewHost(s.ChainID(), n.URL, anchor, r.now().Add(time.Duration(e.Config.Invite)*time.Second), r.now, e.Rand)
	if err != nil {
		return err
	}
	defer h.Close()
	t := h.Ticket()
	if r.box, err = mailbox.New(t, timeout, time.Now); err != nil {
		return err
	}
	defer r.box.Release()
	ctx, cancel := context.WithDeadline(context.Background(), time.Unix(int64(t.Expires), 0))
	defer cancel()
	r.until = time.Unix(int64(t.Expires)+boxGrace, 0)
	o := invite.Open{Mailbox: t.Mailbox(), Key: r.author, Height: head.Height, HeaderHash: head.Hash, Expires: t.Expires + boxGrace}
	if err := o.Sign(r.k, s.ChainID(), e.Rand); err != nil {
		return err
	}
	tok, err := r.box.Open(ctx, &o)
	if err != nil {
		return err
	}
	r.slot, r.open = invite.Slot{Mailbox: t.Mailbox(), Token: tok}, true
	defer r.close()
	e.showTicket(t)
	hello, err := r.box.Get(ctx, r.at(invite.GuestSide, 0))
	if err != nil {
		return expired(err)
	}
	req, err := h.Request(hello)
	if err != nil {
		return err
	}
	fmt.Fprintf(e.Out, "device %s (%s) asks to join, node key %s\n", req.Name, req.Platform, shortID(req.Node))
	d, err := r.draft(&req, last)
	if err != nil {
		return err
	}
	if err := precheck(l, d); err != nil {
		return fmt.Errorf("invite: the network would refuse this Enroll: %w", err)
	}
	a, err := h.Offer(raw, d)
	if err != nil {
		return err
	}
	fmt.Fprint(e.Out, optext.Op(&d.Op, e.nameOf))
	if err := r.box.Put(ctx, &invite.Put{Slot: *r.at(invite.HostSide, 0), Payload: a}); err != nil {
		return err
	}
	code, err := e.readCode(ctx, "the code on the device (empty to cancel): ")
	if err != nil {
		return err
	}
	if code == "" {
		r.notice(h, invite.Notice{Outcome: invite.Cancelled})
		return ErrCancelled
	}
	confirm, err := h.Check(code)
	if err != nil {
		return err
	}
	fmt.Fprintf(e.Out, "type this code into the device: %s\n", e.Paint.Paint(tint.Good, confirm))
	signed, err := r.box.Get(ctx, r.at(invite.GuestSide, 1))
	if err != nil {
		return expired(err)
	}
	if err := h.Signature(signed); err != nil {
		return err
	}
	return r.finish(h, d)
}

func (r *inviter) finish(h *invite.Host, d *draft.Draft) error {
	e, l := r.e, r.l
	head, err := e.sync(l, 0)
	if err != nil || head.Height == 0 {
		r.notice(h, invite.Notice{Outcome: invite.Cancelled})
		return errors.Join(err, errors.New("invite: no verified head before signing"))
	}
	if err := e.current(l); err != nil {
		r.notice(h, invite.Notice{Outcome: invite.Cancelled})
		return err
	}
	if err := precheck(l, d); err != nil {
		r.notice(h, invite.Notice{Outcome: invite.Cancelled})
		return fmt.Errorf("invite: the network would refuse this Enroll: %w", err)
	}
	tx, clients, err := r.signed(d)
	if err != nil {
		r.notice(h, invite.Notice{Outcome: invite.Cancelled})
		return err
	}
	res, cerr := commit(clients, tx)
	var serr error
	var at uint64
	var ok bool
	if cerr == nil {
		_, serr = e.sync(l, uint64(max(res.Height, 0)))
		at, ok = enrolled(l, d)
	}
	ref := e.refString(d.Op.Author, d.Op.Counter)
	until := optext.Stamp(d.Op.NotAfter)
	switch decide(cerr, serr, res.OK, ok) {
	case added:
		r.notice(h, invite.Notice{Outcome: invite.Added, Height: max(at, 1)})
		fmt.Fprintf(e.Out, "%s %s %s in block %d, node %s.0\n", d.Op.Body.Enroll.Name, e.Paint.Paint(tint.Good, "added"), ref, at, ref)
		return nil
	case refused:
		reason := res.CheckLog
		if reason == "" {
			reason = res.Log
		}
		r.notice(h, invite.Notice{Outcome: invite.Refused})
		return fmt.Errorf("invite: %s rejected: %s", ref, printable(reason))
	}
	why := errors.Join(cerr, serr)
	if why == nil {
		why = errors.New("not in the verified chain")
	}
	return fmt.Errorf("%w: %s, valid until %s: %w", ErrUnknown, ref, until, why)
}

func (r *inviter) signed(d *draft.Draft) ([]byte, []*chain.Client, error) {
	if _, err := d.Sign(r.k, r.e.Rand); err != nil {
		return nil, nil, err
	}
	r.k.Wipe()
	_, threshold := r.l.State().Root()
	tx, err := d.AppendEnvelope(nil, int(threshold))
	if err != nil {
		return nil, nil, err
	}
	clients, err := r.e.clients(r.l, &r.cfg)
	return tx, clients, err
}

type verdict uint8

const (
	unknown verdict = iota
	added
	refused
)

func decide(commitErr, syncErr error, anchorOK, applied bool) verdict {
	switch {
	case commitErr != nil:
		return unknown
	case applied:
		return added
	case syncErr != nil:
		return unknown
	case !anchorOK:
		return refused
	}
	return unknown
}

func enrolled(l *ledger.Ledger, d *draft.Draft) (uint64, bool) {
	o := &d.Op
	in, ok := l.Included(o.Author, o.Counter)
	if !ok {
		return 0, false
	}
	s := l.State()
	f, ok := s.FactByRef(op.FactRef{Author: o.Author, Counter: o.Counter})
	if !ok || s.Fact(f).Kind != state.FactNode {
		return 0, false
	}
	return in.Height, s.Key(s.Node(f).Key).ID == o.Body.Enroll.Node.ID()
}

func (r *inviter) at(side invite.Side, i uint8) *invite.Slot {
	s := r.slot
	s.Side, s.Index = side, i
	return &s
}

func (r *inviter) notice(h *invite.Host, n invite.Notice) {
	msg, err := h.Notice(n)
	if err != nil {
		return
	}
	ctx, cancel := context.WithDeadline(context.Background(), r.until)
	defer cancel()
	if r.box.Put(ctx, &invite.Put{Slot: *r.at(invite.HostSide, 1), Payload: msg}) == nil {
		r.open = false
	}
}

func (r *inviter) close() {
	if !r.open {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	r.box.Close(ctx, r.at(invite.HostSide, 0))
}

func (r *inviter) draft(req *invite.Request, last uint64) (*draft.Draft, error) {
	s := r.l.State()
	en := r.en
	en.Node, en.WireGuard, en.Name = req.Node, req.WireGuard, req.Name
	o := op.Op{ChainID: s.ChainID(), Author: r.author.ID(), HasEra: true, Era: r.era, Counter: last + 1,
		NotAfter: r.l.Time() + r.life, Kind: op.KindEnroll}
	o.Body.Enroll = en
	lim := s.Params().Limits
	return draft.New(&o, op.KeyID{}, &lim)
}

func (r *inviter) trial(last uint64) error {
	var req invite.Request
	k, err := sig.GenerateKey(sig.Ed25519, r.e.Rand)
	if err != nil {
		return err
	}
	pk := k.Public()
	k.Wipe()
	if req.Node, err = op.NewPubKey(pk.Alg(), pk.AppendBytes(nil)); err != nil {
		return err
	}
	if _, err := io.ReadFull(r.e.Rand, req.WireGuard[:]); err != nil {
		return err
	}
	req.Name = []byte("invite-" + shortID(req.Node))
	d, err := r.draft(&req, last)
	if err != nil {
		return err
	}
	return precheck(r.l, d)
}

func expired(err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return invite.ErrExpired
	}
	return err
}

func shortID(k op.PubKey) string {
	id := k.ID()
	return hex.EncodeToString(id[:8])
}

func (e *Env) readCode(ctx context.Context, prompt string) (string, error) {
	fmt.Fprint(e.Out, prompt)
	type answer struct {
		line string
		err  error
	}
	got := make(chan answer, 1)
	in := e.In
	go func() {
		line, err := bufio.NewReader(in).ReadString('\n')
		got <- answer{line, err}
	}()
	select {
	case <-ctx.Done():
		fmt.Fprintln(e.Out)
		return "", expired(ctx.Err())
	case a := <-got:
		if a.err != nil && a.line == "" {
			return "", errors.Join(errNoInput, a.err)
		}
		return strings.TrimSpace(a.line), nil
	}
}

func (e *Env) showTicket(t invite.Ticket) {
	s := t.String()
	if c, err := qr.Encode([]byte(s)); err == nil && e.Paint.On() {
		for _, line := range c.Text(4) {
			fmt.Fprintf(e.Out, "\x1b[30;107m%s\x1b[0m\n", line)
		}
	}
	fmt.Fprintf(e.Out, "invitation, valid until %s:\n%s\nwaiting for the device…\n", optext.Stamp(t.Expires), s)
}

type anySignature struct{}

func (anySignature) Verify(sig.Alg, []byte, []byte, *sig.Signature) bool { return true }

func precheck(l *ledger.Ledger, d *draft.Draft) error {
	var blank sig.Signature
	sigs := make([]*sig.Signature, len(d.Slots()))
	for i := range sigs {
		sigs[i] = &blank
	}
	return fold.NewChecker(l.State(), anySignature{}, l.Time()).Check(op.AppendEnvelope(nil, &d.Op, nil, sigs))
}

func anchorAt(s *state.State, pinned []genesis.Key, url string, tc *tls.Config, timeout time.Duration) (op.PubKey, error) {
	u, err := neturl.Parse(url)
	if err != nil {
		return op.PubKey{}, err
	}
	var seen op.KeyID
	c := tc.Clone()
	verify := c.VerifyConnection
	c.VerifyConnection = func(cs tls.ConnectionState) error {
		if err := verify(cs); err != nil {
			return err
		}
		b, err := anchortls.Bound(cs.PeerCertificates[0])
		seen = b.Anchor
		return err
	}
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: timeout}, Config: c}
	conn, err := d.DialContext(context.Background(), "tcp", u.Host)
	if err != nil {
		return op.PubKey{}, fmt.Errorf("invite: %s: %w: %w", url, ErrUnreachable, err)
	}
	conn.Close()
	keys, err := anchorKeys(s, pinned)
	if err != nil {
		return op.PubKey{}, err
	}
	for _, k := range keys {
		if p, err := k.PubKey(); err == nil && p.ID() == seen {
			return p, nil
		}
	}
	return op.PubKey{}, errors.New("invite: the anchor at the package's address holds no key of this network")
}

func (e *Env) inviteBundle(l *ledger.Ledger, head Head, cfg *chainConfig, path string) ([]byte, *bundle.Network, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	old, err := bundle.Parse(b)
	if err != nil {
		return nil, nil, fmt.Errorf("invite: %s: %w", path, err)
	}
	s := l.State()
	if !bytes.Equal(old.ChainID(), s.ChainID()) {
		return nil, nil, errors.New("invite: the package is of another network")
	}
	var f state.FID
	k, found := s.KeyByID(old.Server.ID())
	if found {
		f = state.FID(s.Key(k).Owner)
		found = s.Key(k).Role == state.RoleNode && int(f) < s.Facts() && s.Fact(f).Kind == state.FactNode && s.Node(f).Key == k
	}
	relay := ""
	if old.Relay.IsValid() {
		relay = old.Relay.String()
	}
	raw, _, err := e.buildBundle(l, head, cfg, old.URL, f, found, old.Endpoint, relay)
	if err != nil {
		return nil, nil, fmt.Errorf("invite: %w", err)
	}
	n, err := bundle.Parse(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("invite: %w", err)
	}
	return raw, n, nil
}

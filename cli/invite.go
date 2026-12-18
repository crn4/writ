package cli

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	neturl "net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/bundle"
	"github.com/crn4/writ/cli/chain"
	"github.com/crn4/writ/cli/qr"
	"github.com/crn4/writ/cli/tint"
	"github.com/crn4/writ/draft"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/invite"
	"github.com/crn4/writ/invite/mailbox"
	"github.com/crn4/writ/keyfile"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/optext"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/state"
)

const (
	behindGrace = 30
	submitGrace = 60
)

var (
	ErrCancelled  = errors.New("invite: cancelled")
	ErrUnknown    = errors.New("invite: the outcome is unknown; check writ chain show")
	errNoPrompt   = errors.New("invite: the passphrase must be typed in a terminal")
	errNoInput    = errors.New("invite: no input for the device's code")
	errNotSubject = errors.New("not a subject of this network")
)

const inviteUsage = `writ invite [-area PATH] [-tags PATHS] [-ipv4 A] [-as NAME] [-era REF] [-json]
`

type inviteFlags struct {
	as, era, area, tags, ipv4 string
	json                      bool
}

type inviteEvent struct {
	Event    string `json:"event"`
	As       string `json:"as,omitempty"`
	Era      string `json:"era,omitempty"`
	Until    uint64 `json:"until,omitempty"`
	Ticket   string `json:"ticket,omitempty"`
	Expires  uint64 `json:"expires,omitempty"`
	Name     string `json:"name,omitempty"`
	Platform string `json:"platform,omitempty"`
	Node     string `json:"node,omitempty"`
	Personal bool   `json:"personal,omitempty"`
	IPv4     string `json:"ipv4,omitempty"`
	NewIPv4  bool   `json:"new_ipv4,omitempty"`
	Op       string `json:"op,omitempty"`
	Code     string `json:"code,omitempty"`
	Ref      string `json:"ref,omitempty"`
	Block    uint64 `json:"block,omitempty"`
}

func (e *Env) invite(args []string) error {
	fs := newFlags("invite")
	var f inviteFlags
	fs.StringVar(&f.as, "as", "", "your subject key name (default: the only one that can)")
	fs.StringVar(&f.era, "era", "", "your era (default: the one in force longest)")
	fs.StringVar(&f.area, "area", "", "area of a server device (default: a personal device of yours)")
	fs.StringVar(&f.tags, "tags", "", "tags")
	fs.StringVar(&f.ipv4, "ipv4", "", "IPv4 address (default: a free one never used)")
	fs.BoolVar(&f.json, "json", false, "print the invitation's steps as JSON lines for a program")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	en, err := f.enroll()
	if err != nil {
		return err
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
	r := &inviter{e: e, k: &sig.PrivateKey{}, en: en, flags: f}
	defer r.k.Wipe()
	return r.run()
}

func (f *inviteFlags) enroll() (op.Enroll, error) {
	var en op.Enroll
	var err error
	if en.Tags, err = parsePaths(f.tags); err != nil {
		return en, err
	}
	en.Owner.Personal = f.area == ""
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
	flags   inviteFlags
	want    *op.EraRef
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

func (r *inviter) check(head Head) (uint64, []byte, *bundle.Network, error) {
	e, l := r.e, r.l
	if err := e.current(l); err != nil {
		return 0, nil, nil, err
	}
	s := l.State()
	if k, ok := s.KeyByID(r.author.ID()); !ok || s.Key(k).Dead {
		return 0, nil, nil, errors.New("invite: the key is not a subject of this network")
	}
	era, ok := s.EraByRef(r.era)
	if !ok || s.Death(era) <= e.chainTime(l)+r.life {
		return 0, nil, nil, fmt.Errorf("invite: era %s is no longer in force for an Enroll made now", e.refString(r.era.Author, r.era.Counter))
	}
	last := e.last(s, r.author.ID())
	next, err := e.queue().Next(r.author.ID(), last)
	if err != nil {
		return 0, nil, nil, err
	}
	if next != last+1 {
		return 0, nil, nil, errors.New("invite: this key has queued operations; submit or drop them first")
	}
	if err := e.revokesFirst(l); err != nil {
		return 0, nil, nil, fmt.Errorf("invite: %w", err)
	}
	ahead := int64((invite.OpenSlack-invite.BoxGrace)/time.Second) - int64(e.Config.Invite)
	skew := int64(e.Now()) - int64(e.chainTime(l))
	if skew > ahead {
		return 0, nil, nil, fmt.Errorf("invite: this clock is %d s ahead of the chain; the anchor accepts an invitation only %d s ahead", skew, ahead)
	}
	if -skew > behindGrace {
		return 0, nil, nil, fmt.Errorf("invite: this clock is %d s behind the chain; the mailbox would close before the invitation ends", -skew)
	}
	if s.Params().NotAfterWindow < r.life {
		return 0, nil, nil, errors.New("invite: the network's NotAfter window is shorter than an invitation")
	}
	raw, n, err := e.inviteBundle(l, head, &r.cfg)
	return last, raw, n, err
}

func (r *inviter) run() error {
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
	r.life = e.Config.Invite + uint64(r.cfg.MaxLagSeconds) + 2*uint64(r.cfg.TimeoutSeconds) + submitGrace
	if l.State().Params().NotAfterWindow < r.life {
		return errors.New("invite: the network's NotAfter window is shorter than an invitation")
	}
	if err := r.pick(); err != nil {
		return err
	}
	_, _, n, err := r.check(head)
	if err != nil {
		return err
	}
	tc, _, err := e.anchorTLS(l, &r.cfg)
	if err != nil {
		return err
	}
	timeout := time.Duration(r.cfg.TimeoutSeconds) * time.Second
	at, err := reachable(l.State(), r.cfg.AnchorKeys, n.URLs(), tc, time.Duration(r.cfg.AnchorTimeoutMS)*time.Millisecond)
	if err != nil {
		return err
	}
	r.say(inviteEvent{Event: "passphrase", As: r.name}, func() {})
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
	last, raw, _, err := r.check(head)
	if err != nil {
		return err
	}
	h, chosen, err := r.openBox(at, head, timeout, time.Duration(r.cfg.AnchorTimeoutMS)*time.Millisecond)
	if err != nil {
		return err
	}
	r.skipped(at[:chosen])
	defer h.Close()
	defer r.box.Release()
	t := h.Ticket()
	ctx, cancel := context.WithDeadline(context.Background(), time.Unix(int64(t.Expires), 0))
	defer cancel()
	defer r.close()
	r.say(inviteEvent{Event: "ticket", Ticket: t.String(), Expires: t.Expires}, func() { e.showTicket(t) })
	hello, err := r.box.Get(ctx, r.at(invite.GuestSide, 0))
	if err != nil {
		return expired(err)
	}
	req, err := h.Request(hello)
	if err != nil {
		return err
	}
	asked := inviteEvent{Event: "request", Name: string(req.Name), Platform: req.Platform.String(), Node: shortID(req.Node), Personal: r.en.Owner.Personal}
	if !r.flags.json {
		fmt.Fprintf(e.Out, "device %s (%s) asks to join, node key %s\n", req.Name, req.Platform, asked.Node)
		if r.en.Owner.Personal && !req.Platform.Phone() {
			fmt.Fprintln(e.Out, "it joins as a personal device of yours; for a server, cancel with an empty code and invite it with -area")
		}
	}
	if !r.en.HasIPv4 {
		ip, ok := freeIPv4(l.State())
		if !ok {
			return errors.New("invite: no IPv4 address of the network is left that was never used; give -ipv4")
		}
		r.en.IPv4, r.en.HasIPv4, asked.NewIPv4 = ip, true, true
		if !r.flags.json {
			fmt.Fprintf(e.Out, "IPv4 %s (new)\n", netip.AddrFrom4(ip))
		}
	}
	asked.IPv4 = netip.AddrFrom4(r.en.IPv4).String()
	d, err := r.draft(&req, last)
	if err != nil {
		return err
	}
	if err := e.enrollCheck(l, d); err != nil {
		return fmt.Errorf("invite: the network would refuse this Enroll: %w", err)
	}
	a, err := h.Offer(raw, d)
	if err != nil {
		return err
	}
	asked.Op = optext.Op(&d.Op, e.nameOf)
	r.say(asked, func() { fmt.Fprint(e.Out, asked.Op) })
	if err := r.box.Put(ctx, &invite.Put{Slot: *r.at(invite.HostSide, 0), Payload: a}); err != nil {
		return err
	}
	prompt := "the code on the device (empty to cancel): "
	r.say(inviteEvent{Event: "code"}, func() {})
	if r.flags.json {
		prompt = ""
	}
	code, err := e.readCode(ctx, prompt)
	if err != nil {
		r.notice(h, invite.Notice{Outcome: invite.Cancelled})
		return err
	}
	if code == "" {
		r.notice(h, invite.Notice{Outcome: invite.Cancelled})
		return ErrCancelled
	}
	confirm, err := h.Check(code)
	if err != nil {
		r.notice(h, invite.Notice{Outcome: invite.Cancelled})
		return err
	}
	r.say(inviteEvent{Event: "confirm", Code: confirm}, func() {
		fmt.Fprintf(e.Out, "type this code into the device: %s\n", e.Paint.Paint(tint.Good, confirm))
	})
	signed, err := r.box.Get(ctx, r.at(invite.GuestSide, 1))
	if err != nil {
		return expired(err)
	}
	if err := h.Signature(signed); err != nil {
		return err
	}
	r.say(inviteEvent{Event: "signed"}, func() {})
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
	if err := e.revokesFirst(l); err != nil {
		r.notice(h, invite.Notice{Outcome: invite.Cancelled})
		return fmt.Errorf("invite: %w", err)
	}
	if err := e.enrollCheck(l, d); err != nil {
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
		r.say(inviteEvent{Event: "added", Name: string(d.Op.Body.Enroll.Name), Ref: ref, Block: at, Node: ref + ".0"}, func() {
			fmt.Fprintf(e.Out, "%s %s %s in block %d, node %s.0\n", d.Op.Body.Enroll.Name, e.Paint.Paint(tint.Good, "added"), ref, at, ref)
		})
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
		NotAfter: r.e.chainTime(r.l) + r.life, Kind: op.KindEnroll}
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
	return r.e.enrollCheck(r.l, d)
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

func (r *inviter) say(ev inviteEvent, human func()) {
	if r.flags.json {
		json.NewEncoder(r.e.Out).Encode(ev)
		return
	}
	human()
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
		if prompt != "" {
			fmt.Fprintln(e.Out)
		}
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
	fmt.Fprintf(e.Out, "invitation, valid until %s, %s left:\n%s\nwaiting for the device…\n", optext.Stamp(t.Expires), left(t.Expires, e.Now()), s)
}

type anySignature struct{}

func (anySignature) Verify(sig.Alg, []byte, []byte, *sig.Signature) bool { return true }

func (e *Env) enrollCheck(l *ledger.Ledger, d *draft.Draft) error {
	err := precheck(l, d, e.chainTime(l))
	if errors.Is(err, fold.ErrTaken) {
		if why := e.whyTaken(l, &d.Op.Body.Enroll); why != fold.ErrTaken {
			return fmt.Errorf("%w: %v", err, why)
		}
	}
	return err
}

func precheck(l *ledger.Ledger, d *draft.Draft, now uint64) error {
	var blank sig.Signature
	sigs := make([]*sig.Signature, len(d.Slots()))
	for i := range sigs {
		sigs[i] = &blank
	}
	return fold.NewChecker(l.State(), anySignature{}, now).Check(op.AppendEnvelope(nil, &d.Op, nil, sigs))
}

type mailboxAt struct {
	url    string
	anchor op.PubKey
	err    error
}

func reachable(s *state.State, pinned []genesis.Key, urls []string, tc *tls.Config, timeout time.Duration) ([]mailboxAt, error) {
	found := make([]mailboxAt, len(urls))
	var wg sync.WaitGroup
	for i, u := range urls {
		wg.Add(1)
		go func() {
			defer wg.Done()
			found[i].url = u
			found[i].anchor, found[i].err = anchorAt(s, pinned, u, tc, timeout)
		}()
	}
	wg.Wait()
	if !slices.ContainsFunc(found, func(b mailboxAt) bool { return b.err == nil }) {
		return nil, noMailbox(found)
	}
	return found, nil
}

func noMailbox(boxes []mailboxAt) error {
	errs := make([]error, 0, len(boxes))
	for _, b := range boxes {
		errs = append(errs, fmt.Errorf("invite: %s: %w", b.url, b.err))
	}
	return errors.Join(errs...)
}

func (r *inviter) skipped(boxes []mailboxAt) {
	if r.flags.json {
		return
	}
	for _, b := range boxes {
		if b.err == nil {
			continue
		}
		fmt.Fprintf(r.e.Out, "no mailbox at %s: %s\n", optext.Shown(b.url), optext.Shown(b.err.Error()))
	}
}

func (r *inviter) openBox(boxes []mailboxAt, head Head, timeout, ask time.Duration) (*invite.Host, int, error) {
	e := r.e
	s := r.l.State()
	for i := range boxes {
		b := &boxes[i]
		if b.err != nil {
			continue
		}
		h, err := invite.NewHost(s.ChainID(), b.url, b.anchor, r.now().Add(time.Duration(e.Config.Invite)*time.Second), r.now, e.Rand)
		if err != nil {
			return nil, 0, err
		}
		t := h.Ticket()
		c, err := mailbox.New(t, timeout, time.Now)
		if err != nil {
			h.Close()
			return nil, 0, err
		}
		o := invite.Open{Mailbox: t.Mailbox(), Key: r.author, Height: head.Height, HeaderHash: head.Hash, Expires: t.Expires + uint64(invite.BoxGrace/time.Second)}
		if err := o.Sign(r.k, s.ChainID(), e.Rand); err != nil {
			h.Close()
			c.Release()
			return nil, 0, err
		}
		ctx, cancel := context.WithTimeout(context.Background(), ask)
		tok, err := c.Open(ctx, &o)
		cancel()
		if err != nil {
			h.Close()
			c.Release()
			if u, ok := errors.AsType[*neturl.Error](err); ok {
				err = u.Err
			}
			b.err = err
			continue
		}
		r.box, r.until = c, time.Unix(int64(t.Expires), 0).Add(invite.BoxGrace)
		r.slot, r.open = invite.Slot{Mailbox: t.Mailbox(), Token: tok}, true
		return h, i, nil
	}
	return nil, 0, noMailbox(boxes)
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
		return op.PubKey{}, fmt.Errorf("%w: %w", ErrUnreachable, err)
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

func (e *Env) inviteBundle(l *ledger.Ledger, head Head, cfg *chainConfig) ([]byte, *bundle.Network, error) {
	ent := cfg.Entry
	if ent == nil {
		return nil, nil, errors.New("invite: no server for devices yet; run writ chain bundle -server REF -endpoint IP:PORT [-rpc URLS] [-relay RELAYS] once")
	}
	server, err := ent.Server.PubKey()
	if err != nil {
		return nil, nil, fmt.Errorf("invite: chain.json server: %w", err)
	}
	ep, err := netip.ParseAddrPort(ent.Endpoint)
	if err != nil {
		return nil, nil, fmt.Errorf("invite: chain.json endpoint %q: %w", ent.Endpoint, ErrValue)
	}
	s := l.State()
	var f state.FID
	k, found := s.KeyByID(server.ID())
	if found {
		f = state.FID(s.Key(k).Owner)
		found = s.Key(k).Role == state.RoleNode && int(f) < s.FactCount() && s.Fact(f).Kind == state.FactNode && s.Node(f).Key == k
	}
	var raw []byte
	devices, err := rosterAnchors(s, ent.anchors())
	if err == nil {
		raw, _, err = e.buildBundle(l, head, cfg, devices, f, found, ep)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("invite: %w; if the server changed, run writ chain bundle -server REF -endpoint IP:PORT [-rpc URLS] [-relay RELAYS] again", err)
	}
	n, err := bundle.Parse(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("invite: %w", err)
	}
	return raw, n, nil
}

func (e *Env) whyTaken(l *ledger.Ledger, en *op.Enroll) error {
	s, t := l.State(), e.chainTime(l)
	for _, id := range [2]op.KeyID{en.Node.ID(), op.WireGuardID(&en.WireGuard)} {
		if k, ok := s.KeyByID(id); ok {
			return fmt.Errorf("the device's keys are already in the network%s; make new keys on the device", e.keyHolder(s, k))
		}
	}
	scope := state.KID(0)
	if en.Owner.Personal {
		k, ok := s.KeyByID(en.Owner.Subject)
		if !ok {
			return fold.ErrTaken
		}
		scope = k
	}
	if h, ok := s.NameHolder(en.Owner.Personal, scope, en.Owner.Area, en.Name, t); ok {
		return e.held(s, t, h, fmt.Sprintf("the name %s", en.Name))
	}
	if en.HasIPv4 {
		if h, ok := s.IPv4Holder(en.IPv4, t); ok {
			return e.held(s, t, h, fmt.Sprintf("the IPv4 address %s", netip.AddrFrom4(en.IPv4)))
		}
	}
	return fold.ErrTaken
}

func (e *Env) keyHolder(s *state.State, k state.KID) string {
	key := s.Key(k)
	f := state.FID(key.Owner)
	if (key.Role != state.RoleNode && key.Role != state.RoleWireGuard) || int(f) >= s.FactCount() || s.Fact(f).Kind != state.FactNode {
		return ""
	}
	return " (node " + e.factString(s, f) + ")"
}

func (e *Env) held(s *state.State, t uint64, h state.FID, what string) error {
	gone := s.NodeRemoval(h)
	if gone > t {
		return fmt.Errorf("%s is held by node %s; choose another", what, e.factString(s, h))
	}
	free := gone + s.Params().Quarantine
	return fmt.Errorf("%s was used by node %s and is free again at %s, in %s; choose another", what, e.factString(s, h), optext.Stamp(free), left(free, t))
}

func left(until, now uint64) string {
	if until <= now {
		return "0 s"
	}
	d := time.Duration(until-now) * time.Second
	switch {
	case d >= 48*time.Hour:
		return fmt.Sprintf("%d days", int(d/(24*time.Hour)))
	case d >= 2*time.Hour:
		return fmt.Sprintf("%d hours", int(d/time.Hour))
	case d >= 2*time.Minute:
		return fmt.Sprintf("%d min", int(d/time.Minute))
	}
	return fmt.Sprintf("%d s", int(d/time.Second))
}

func freeIPv4(s *state.State) ([4]byte, bool) {
	used := map[uint32]bool{}
	for f := range s.FactCount() {
		if s.Fact(state.FID(f)).Kind != state.FactNode {
			continue
		}
		if n := s.Node(state.FID(f)); n.HasIPv4 {
			used[ipv4Key(n.IPv4)] = true
		}
	}
	for a := ipv4Key([4]byte{100, 64, 0, 1}); a < ipv4Key([4]byte{100, 127, 255, 255}); a++ {
		if !used[a] {
			return [4]byte{byte(a >> 24), byte(a >> 16), byte(a >> 8), byte(a)}, true
		}
	}
	return [4]byte{}, false
}

func ipv4Key(a [4]byte) uint32 {
	return uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])
}

type eraChoice struct {
	name string
	file []byte
	pub  op.PubKey
	eras []state.EID
	why  error
}

func (r *inviter) pick() error {
	e, s, t := r.e, r.l.State(), r.e.chainTime(r.l)
	if r.flags.era != "" {
		ref, err := e.eraRef(r.flags.era)
		if err != nil {
			return err
		}
		r.want = &ref
	}
	names := []string{r.flags.as}
	if r.flags.as == "" {
		entries, err := os.ReadDir(e.Config.Keys())
		if err != nil {
			return err
		}
		names = names[:0]
		for _, en := range entries {
			if name, ok := strings.CutSuffix(en.Name(), ".key"); ok && validName(name) {
				names = append(names, name)
			}
		}
	}
	var ok, tried []eraChoice
	var errs []error
	for _, name := range names {
		if !validName(name) {
			return ErrName
		}
		c, err := r.choices(s, t, name)
		if err != nil {
			if r.flags.as != "" {
				return err
			}
			if !errors.Is(err, errNotSubject) {
				errs = append(errs, err)
			}
			continue
		}
		if len(c.eras) > 0 {
			ok = append(ok, c)
		} else if c.why != nil {
			tried = append(tried, c)
		}
	}
	switch {
	case len(ok) == 1:
	case len(ok) > 1:
		var list []string
		for _, c := range ok {
			list = append(list, c.name)
		}
		return fmt.Errorf("invite: several keys here can invite (%s); choose one with -as", strings.Join(list, ", "))
	case len(tried) == 1:
		return fmt.Errorf("invite: the network would refuse an Enroll by %s: %w", tried[0].name, tried[0].why)
	case len(tried) > 1:
		var list []string
		for _, c := range tried {
			list = append(list, c.name+": "+c.why.Error())
		}
		return fmt.Errorf("invite: no key here can invite such a device (%s)", strings.Join(list, "; "))
	case len(errs) > 0:
		return errors.Join(errs...)
	default:
		return errors.New("invite: no key here is a subject of this network with an era in force")
	}
	c := ok[0]
	era, err := r.choose(s, &c)
	if err != nil {
		return err
	}
	r.name, r.keyFile, r.author, r.era = c.name, c.file, c.pub, eraRefOf(s, era)
	if r.en.Owner.Personal {
		r.en.Owner.Subject = c.pub.ID()
	}
	eraRef := e.refString(r.era.Author, r.era.Counter)
	r.say(inviteEvent{Event: "start", As: c.name, Era: eraRef, Until: s.Death(era)}, func() {
		fmt.Fprintf(e.Out, "inviting as %s in era %s, in force until %s\n", c.name, eraRef, optext.Stamp(s.Death(era)))
	})
	return nil
}

func (r *inviter) choices(s *state.State, t uint64, name string) (eraChoice, error) {
	c := eraChoice{name: name}
	var err error
	if c.file, err = keyfile.Read(r.e.keyPath(name)); err != nil {
		return c, fmt.Errorf("key %s: %w", name, err)
	}
	if c.pub, err = keyfile.Public(c.file); err != nil {
		return c, err
	}
	k, found := s.KeyByID(c.pub.ID())
	if !found || s.Key(k).Role != state.RoleSubject || s.Key(k).Dead {
		return c, fmt.Errorf("invite: %s: %w", name, errNotSubject)
	}
	var only state.EID = state.NoEra
	if r.want != nil {
		e, ok := s.EraByRef(*r.want)
		if !ok || s.Era(e).Subject != k {
			return c, fmt.Errorf("invite: %s is not an era of %s", r.flags.era, name)
		}
		only = e
	}
	last := r.e.last(s, c.pub.ID())
	for i := range s.EraCount() {
		e := state.EID(i)
		if s.Era(e).Subject != k || only != state.NoEra && e != only || !s.Alive(e, t) {
			continue
		}
		if s.Death(e) <= t+r.life {
			ref := eraRefOf(s, e)
			c.why = fmt.Errorf("era %s ends at %s, before an Enroll made now would expire", r.e.refString(ref.Author, ref.Counter), optext.Stamp(s.Death(e)))
			continue
		}
		r.author, r.era = c.pub, eraRefOf(s, e)
		if r.en.Owner.Personal {
			r.en.Owner.Subject = c.pub.ID()
		}
		if err := r.trial(last); err != nil {
			c.why = err
			continue
		}
		c.eras = append(c.eras, e)
	}
	return c, nil
}

func (r *inviter) choose(s *state.State, c *eraChoice) (state.EID, error) {
	best := c.eras[0]
	for _, e := range c.eras[1:] {
		if s.Era(e).Issuer != s.Era(best).Issuer {
			var list []string
			for _, x := range c.eras {
				ref := eraRefOf(s, x)
				list = append(list, r.e.refString(ref.Author, ref.Counter))
			}
			return 0, fmt.Errorf("invite: %s holds eras from different issuers (%s); choose one with -era", c.name, strings.Join(list, ", "))
		}
		if s.Death(e) >= s.Death(best) {
			best = e
		}
	}
	return best, nil
}

func eraRefOf(s *state.State, e state.EID) op.EraRef {
	era := s.Era(e)
	r := op.EraRef{Counter: era.RefCounter}
	if era.RefAuthor != state.NoKey {
		r.Author = s.Key(era.RefAuthor).ID
	}
	return r
}

package cli

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/authz"
	"github.com/crn4/writ/chain"
	"github.com/crn4/writ/draft"
	"github.com/crn4/writ/endpoint"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/optext"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/state"
	"github.com/crn4/writ/tint"
)

const anchorUsage = `writ anchor add SPEC -key ROOT-KEYS [-wait DUR] | anchor remove VALIDATOR -key ROOT-KEYS | anchor list
SPEC is the line writ-anchor init -join prints: VALIDATOR:FRESHNESS@IP:PORT/P2P-PORT/NODE-ID@CHAIN
`

const (
	addSlack      = 600
	defaultWait   = "10m"
	readyPoll     = time.Second
	maxRefusalLog = 512
)

var (
	ErrSpec     = errors.New("anchor spec: want VALIDATOR:FRESHNESS@IP:PORT/P2P-PORT/NODE-ID@CHAIN, the line writ-anchor init -join prints")
	ErrNotReady = errors.New("the new anchor is not ready")
)

type anchorSpec struct {
	chain  string
	anchor op.Anchor
}

func parseAnchorSpec(s string) (anchorSpec, error) {
	keys, rest, ok := strings.Cut(s, "@")
	at, chainID, ok2 := strings.Cut(rest, "@")
	if !ok || !ok2 || strings.Contains(keys+at, ",") || chainID == "" || len(chainID) > op.MaxChainID ||
		strings.ContainsFunc(chainID, func(r rune) bool { return !unicode.IsPrint(r) || unicode.IsSpace(r) }) {
		return anchorSpec{}, ErrSpec
	}
	as, err := anchorList(keys + "@" + at)
	if err != nil || len(as) != 1 || !as[0].HasEndpoint {
		return anchorSpec{}, fmt.Errorf("%w: %v", ErrSpec, err)
	}
	return anchorSpec{chain: chainID, anchor: as[0]}, nil
}

func serviceURL(e *op.Endpoint) string {
	return endpoint.URL(netip.AddrPortFrom(e.Addr.Netip(), e.Port))
}

func rpcAtIP(rpc []string, addressless bool, e *op.Endpoint) error {
	if !addressless {
		return nil
	}
	ip := e.Addr.Netip()
	for _, u := range rpc {
		p, err := url.Parse(u)
		if err != nil {
			continue
		}
		if a, err := netip.ParseAddr(p.Hostname()); err == nil && a.Unmap() == ip {
			return fmt.Errorf("rpc of chain.json lists %s at the IP of %s while an anchor of the set has no address in the state: one anchor per IP (if the anchor at %s was removed, take it out of rpc): %w",
				u, serviceURL(e), u, ErrValue)
		}
	}
	return nil
}

func specLine(s *state.State, a *state.Anchor) string {
	return fmt.Sprintf("%x:%x", a.Validator[:], s.Key(a.Freshness).Raw()) + endpointSpecOf(&a.Endpoint)
}

func endpointSpecOf(e *op.Endpoint) string {
	if e.Port == 0 {
		return ""
	}
	return "@" + e.String()
}

func (e *Env) anchorCmd(args []string) error {
	if len(args) == 0 {
		fmt.Fprint(e.Out, anchorUsage)
		return ErrUsage
	}
	switch args[0] {
	case "add":
		return e.anchorAdd(args[1:])
	case "remove":
		return e.anchorRemove(args[1:])
	case "list":
		if len(args) != 1 {
			return ErrUsage
		}
		return e.anchorList()
	}
	fmt.Fprint(e.Out, anchorUsage)
	return ErrUsage
}

func (e *Env) anchorList() error {
	l, err := e.ledger()
	if err != nil {
		return err
	}
	s, t := l.State(), e.chainTime(l)
	fmt.Fprintf(e.Out, "height %d, time %s, rules %d\n", l.Height(), optext.Stamp(l.Time()), s.Version(t))
	for i := range s.Control().Anchors {
		a := &s.Control().Anchors[i]
		since := "since the genesis or a Regenesis, mature"
		switch {
		case a.Since != 0 && a.Since <= t && t-a.Since >= authz.AnchorTenure:
			since = "added " + optext.Stamp(a.Since) + ", mature"
		case a.Since != 0:
			since = "added " + optext.Stamp(a.Since) + ", " + e.Paint.Paint(tint.Warn, "mature from "+optext.Stamp(a.Since+authz.AnchorTenure))
		}
		where := ""
		if a.Endpoint.Port == 0 {
			where = ", address from chain.json"
		}
		fmt.Fprintf(e.Out, "anchor %s, %s%s\n", specLine(s, a), since, where)
	}
	return nil
}

type rootSigner struct {
	name  string
	index uint8
}

func (e *Env) rootSigners(s *state.State, names string) ([]rootSigner, error) {
	roots, threshold := s.Root()
	var out []rootSigner
	for _, name := range split(names) {
		p, err := e.public(name)
		if err != nil {
			return nil, err
		}
		i := slices.IndexFunc(roots, func(r state.KID) bool { return s.Key(r).ID == p.ID() })
		if i < 0 {
			return nil, fmt.Errorf("key %s is not a root key of the chain: %w", name, ErrValue)
		}
		if slices.ContainsFunc(out, func(r rootSigner) bool { return r.index == uint8(i) }) {
			return nil, fmt.Errorf("root key %s twice: %w", name, ErrValue)
		}
		out = append(out, rootSigner{name, uint8(i)})
	}
	if len(out) < int(threshold) {
		return nil, fmt.Errorf("the root threshold is %d: give %d root keys with -key: %w", threshold, threshold, ErrValue)
	}
	return out[:threshold], nil
}

func (e *Env) rootDraft(l *ledger.Ledger, body op.AnchorSet, notAfter uint64) (*draft.Draft, error) {
	s := l.State()
	root := op.KeyID{}
	queued, err := e.queue().Counters(root)
	if err != nil {
		return nil, err
	}
	if len(queued) > 0 {
		return nil, fmt.Errorf("root drafts %v are queued: one change at a time; submit or drop them first: %w", queued, ErrValue)
	}
	o := op.Op{ChainID: s.ChainID(), Author: root, Counter: e.last(s, root) + 1, NotAfter: notAfter, Kind: op.KindAnchorSet}
	o.Body.AnchorSet = body
	lim := s.Params().Limits
	return draft.New(&o, op.KeyID{}, &lim)
}

func (e *Env) signRoot(l *ledger.Ledger, d *draft.Draft, signers []rootSigner) ([]byte, error) {
	_, threshold := l.State().Root()
	for _, r := range signers {
		k, err := e.private(r.name)
		if err != nil {
			return nil, err
		}
		if err := d.SignRoot(&k, r.index, int(threshold), e.Rand); err != nil {
			return nil, err
		}
	}
	tx, err := d.AppendEnvelope(nil, int(threshold))
	if err != nil {
		return nil, err
	}
	if err := l.Chain().Try(tx, e.chainTime(l)); err != nil {
		return nil, fmt.Errorf("the chain would refuse the operation: %w", err)
	}
	return tx, nil
}

func (e *Env) addProblem(s *state.State, t uint64, sp *anchorSpec) error {
	a := &sp.anchor
	if sp.chain != string(s.ChainID()) {
		return fmt.Errorf("the spec is for chain %q, this home follows %q: %w", sp.chain, s.ChainID(), ErrValue)
	}
	if v := s.Version(t); v < 1 {
		return fmt.Errorf("the chain runs rules %d; an anchor with an address needs rules 1: %w", v, ErrValue)
	}
	cur := s.Control().Anchors
	for i := range cur {
		if cur[i].Validator == a.Validator {
			return fmt.Errorf("validator %x is already an anchor: %w", a.Validator[:], ErrValue)
		}
	}
	if _, known := s.KeyByID(a.Freshness.ID()); known {
		return fmt.Errorf("the freshness key %x is already a key of the chain: %w", a.Freshness.Bytes, ErrValue)
	}
	if !params.PublicAddress(&a.Endpoint.Addr, s.Params().NetworkPrefix) {
		return fmt.Errorf("the address of %s is reserved or inside the network: %w", serviceURL(&a.Endpoint), ErrValue)
	}
	add, err := op.NewAnchors(*a)
	if err != nil {
		return err
	}
	set := op.AnchorSet{Add: add}
	if !authz.EndpointsDistinct(cur, &set) {
		return fmt.Errorf("an anchor of the set already has the IP address or the node ID of %s: %w", serviceURL(&a.Endpoint), ErrValue)
	}
	if !authz.AnchorChange1(cur, &set.Remove, 1, t) {
		return fmt.Errorf("no anchor of the set is mature (%s in the set); wait until one is: %w", time.Duration(authz.AnchorTenure)*time.Second, ErrValue)
	}
	return nil
}

func (e *Env) transport(tc *tls.Config) *http.Transport {
	return &http.Transport{TLSClientConfig: tc, DialContext: e.Dial}
}

func (e *Env) pinnedClient(chainID []byte, a *op.Anchor, timeout time.Duration) (*http.Client, sig.PublicKey, error) {
	key, err := sig.ParsePublicKey(a.Freshness.Alg, a.Freshness.Bytes)
	if err != nil {
		return nil, sig.PublicKey{}, err
	}
	pinned := []fresh.Anchor{{ID: a.Freshness.ID(), Key: key}}
	tc := anchortls.Client(chainID, func() ([]fresh.Anchor, error) { return pinned, nil }, time.Now)
	return &http.Client{Transport: e.transport(tc), CheckRedirect: anchortls.RefuseRedirect, Timeout: timeout}, key, nil
}

var errNotUp = errors.New("the new anchor is not up yet")

type httpStatus struct {
	code int
	msg  string
}

func (h *httpStatus) Error() string { return h.msg }

func post(client *http.Client, url string, body []byte, limit int64) ([]byte, error) {
	res, err := client.Post(url, "application/cbor", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		why, _ := io.ReadAll(io.LimitReader(res.Body, maxRefusalLog))
		return nil, &httpStatus{code: res.StatusCode, msg: fmt.Sprintf("%s: %s", res.Status, printable(strings.TrimSpace(string(why))))}
	}
	return io.ReadAll(io.LimitReader(res.Body, limit))
}

func notUp(err error) bool {
	var ne net.Error
	var hs *httpStatus
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETUNREACH) ||
		errors.As(err, &ne) && ne.Timeout() || errors.As(err, &hs) && hs.code == http.StatusServiceUnavailable
}

func cosign(client *http.Client, url string, d *draft.Draft, a *op.Anchor) error {
	b, err := post(client, url+"/anchor-set", d.Append(nil), sig.SignatureSize+1)
	if err != nil {
		if notUp(err) {
			return fmt.Errorf("the new anchor at %s did not co-sign: %w: %w", url, errNotUp, err)
		}
		return fmt.Errorf("the new anchor at %s did not co-sign: %w", url, err)
	}
	if len(b) != sig.SignatureSize {
		return fmt.Errorf("the new anchor at %s answered %d bytes, not a signature: %w", url, len(b), ErrValue)
	}
	var s sig.Signature
	copy(s[:], b)
	if err := d.Add(a.Freshness, &s); err != nil {
		return fmt.Errorf("the new anchor's co-signature: %w", err)
	}
	return nil
}

func (e *Env) introduce(l *ledger.Ledger, c *chainConfig, tx []byte) error {
	s := l.State()
	set, err := anchortls.Anchors(s)
	if err != nil {
		return err
	}
	chainID := s.ChainID()
	took := make(map[op.KeyID]bool, len(set))
	var problems []error
	for _, u := range rosterURLs(s, c.RPC) {
		var bound op.KeyID
		tc := anchortls.Client(chainID, func() ([]fresh.Anchor, error) { return set, nil }, time.Now)
		verify := tc.VerifyConnection
		tc.VerifyConnection = func(cs tls.ConnectionState) error {
			if err := verify(cs); err != nil {
				return err
			}
			b, err := anchortls.Bound(cs.PeerCertificates[0])
			bound = b.Anchor
			return err
		}
		tr := e.transport(tc)
		client := &http.Client{Transport: tr, CheckRedirect: anchortls.RefuseRedirect, Timeout: time.Duration(c.TimeoutSeconds) * time.Second}
		_, err := post(client, u+"/introduce", tx, maxRefusalLog)
		tr.CloseIdleConnections()
		if err != nil {
			problems = append(problems, fmt.Errorf("%s: %w", u, err))
			continue
		}
		took[bound] = true
		fmt.Fprintf(e.Out, "  introduced to %s\n", u)
	}
	var missing []string
	n := 0
	cur := s.Control().Anchors
	for i, a := range set {
		if took[a.ID] {
			n++
		} else {
			missing = append(missing, fmt.Sprintf("%x", cur[i].Validator[:8]))
		}
	}
	if !overTwoThirds(n, len(set)) {
		return fmt.Errorf("anchors %s did not take the introduction and those that did hold no more than 2/3 of the set; list in rpc of chain.json every anchor without an address in the state: %w", strings.Join(missing, ", "), errors.Join(append(problems, ErrValue)...))
	}
	if len(missing) > 0 {
		fmt.Fprintf(e.Out, "  %s: anchors %s did not take the introduction\n", e.Paint.Paint(tint.Warn, "warning"), strings.Join(missing, ", "))
	}
	return nil
}

func overTwoThirds(n, set int) bool { return 3*n > 2*set }

func signedBy(chainID []byte, p *fresh.Pulse, id op.KeyID, key *sig.PublicKey) bool {
	for i := range p.Sigs {
		s := &p.Sigs[i]
		if s.Anchor == id && key.Verify(fresh.AppendPulseMessage(nil, chainID, p.Height, &p.Hash, s.Time), &s.Sig) {
			return true
		}
	}
	return false
}

func (e *Env) readyOnce(l *ledger.Ledger, client *http.Client, url string, a *op.Anchor, key *sig.PublicKey, timeout time.Duration) error {
	if _, err := e.sync(l, 0); err != nil {
		return err
	}
	head := l.Height()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	ans, nonce, err := askPulse(ctx, client, url)
	if err != nil {
		if strings.HasPrefix(err.Error(), "503") {
			return fmt.Errorf("its pulse: %w: it has not caught up, cannot reach the anchors over p2p, or its clock is not synchronized", err)
		}
		return fmt.Errorf("its pulse: %w", err)
	}
	chainID := l.State().ChainID()
	if ans.Anchor != a.Freshness.ID() || !fresh.VerifyAnswer(chainID, &nonce, &ans, key) {
		return errors.New("its answer is not signed by the key of the spec")
	}
	if !signedBy(chainID, &ans.Pulse, a.Freshness.ID(), key) {
		return fmt.Errorf("its pulse at block %d carries no signature of its own", ans.Pulse.Height)
	}
	if ans.Pulse.Height < head {
		return fmt.Errorf("it is at block %d, the chain at %d", ans.Pulse.Height, head)
	}
	if ans.Pulse.Height > l.Height() {
		if _, err := e.sync(l, ans.Pulse.Height); err != nil {
			return err
		}
	}
	t, ok := pulseTime(l, &ans.Pulse)
	if !ok {
		return fmt.Errorf("its pulse at block %d is not signed by more than 2/3 of the set", ans.Pulse.Height)
	}
	if t+fresh.DefaultLag < ans.Clock || ans.Clock+fresh.DefaultLag < t {
		return fmt.Errorf("its clock %s is more than %d s off the pulse time %s", optext.Stamp(ans.Clock), fresh.DefaultLag, optext.Stamp(t))
	}
	return nil
}

func (e *Env) awaitReady(l *ledger.Ledger, c *chainConfig, a *op.Anchor, wait time.Duration) error {
	client, key, err := e.pinnedClient(l.State().ChainID(), a, time.Duration(c.TimeoutSeconds)*time.Second)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	url := serviceURL(&a.Endpoint)
	deadline := time.Now().Add(wait)
	for {
		err := e.readyOnce(l, client, url, a, &key, time.Duration(c.AnchorTimeoutMS)*time.Millisecond)
		if err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%w after %s: %w", ErrNotReady, wait.Round(time.Second), err)
		}
		time.Sleep(readyPoll)
	}
}

func (e *Env) liveAfter(l *ledger.Ledger, c *chainConfig, removed op.ValidatorKey) error {
	s := l.State()
	set, err := anchortls.Anchors(s)
	if err != nil {
		return err
	}
	cur := s.Control().Anchors
	chainID := s.ChainID()
	tc := anchortls.Client(chainID, func() ([]fresh.Anchor, error) { return set, nil }, time.Now)
	tr := e.transport(tc)
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, CheckRedirect: anchortls.RefuseRedirect}
	urls := rosterURLs(s, c.RPC)
	heardc := make(chan heard, len(urls))
	timeout := time.Duration(c.AnchorTimeoutMS) * time.Millisecond
	for _, u := range urls {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			a, nonce, err := askPulse(ctx, client, u)
			heardc <- heard{a: a, nonce: nonce, ok: err == nil}
		}()
	}
	var answers []heard
	for range urls {
		if h := <-heardc; h.ok {
			answers = append(answers, h)
		}
	}
	now := e.chainTime(l)
	live := make([]bool, len(set))
	for _, h := range answers {
		j := slices.IndexFunc(set, func(x fresh.Anchor) bool { return x.ID == h.a.Anchor })
		if j < 0 || !fresh.VerifyAnswer(chainID, &h.nonce, &h.a, &set[j].Key) || h.a.Clock+fresh.DefaultLag < now {
			continue
		}
		if h.a.Pulse.Height > l.Height() {
			if _, err := e.sync(l, h.a.Pulse.Height); err != nil {
				return err
			}
		}
		if t, ok := pulseTime(l, &h.a.Pulse); ok && t+fresh.DefaultLag >= h.a.Clock {
			live[j] = true
		}
	}
	n, total := 0, 0
	var silent []string
	for i := range cur {
		if cur[i].Validator == removed {
			continue
		}
		total++
		if live[i] {
			n++
		} else {
			silent = append(silent, fmt.Sprintf("%x", cur[i].Validator[:8]))
		}
	}
	if !overTwoThirds(n, total) {
		return fmt.Errorf("anchors %s give no fresh pulse, and those that do hold no more than 2/3 of the set after the removal, which would stop the chain; bring them back (and list in rpc of chain.json every anchor without an address in the state) first: %w", strings.Join(silent, ", "), ErrValue)
	}
	return nil
}

func (e *Env) sendRoot(l *ledger.Ledger, c *chainConfig, d *draft.Draft, tx []byte) (uint64, error) {
	clients, err := e.clients(l, c)
	if err != nil {
		return 0, err
	}
	res, err := commit(clients, tx)
	if err != nil {
		return 0, fmt.Errorf("the operation was sent and its outcome is not known (%s); see writ anchor list: %w", printable(answered(err)), ErrUnreachable)
	}
	if !res.OK {
		reason := res.CheckLog
		if reason == "" {
			reason = res.Log
		}
		return 0, fmt.Errorf("the chain refused the operation: %s", printable(reason))
	}
	if _, err := e.sync(l, uint64(res.Height)); err != nil {
		return 0, err
	}
	at, ok := e.applied(l, &d.Op)
	if !ok {
		return 0, fmt.Errorf("the operation is not in the verified chain up to block %d; see writ anchor list: %w", l.Height(), ErrUnreachable)
	}
	return at, nil
}

func (e *Env) chainLedger(what string) (*ledger.Ledger, chainConfig, error) {
	if !e.chainMode() {
		return nil, chainConfig{}, fmt.Errorf("anchor %s: no chain; run writ chain init", what)
	}
	c, err := e.chainConfig()
	if err != nil {
		return nil, c, err
	}
	l, err := e.ledger()
	return l, c, err
}

func (e *Env) anchorAdd(args []string) error {
	fs := newFlags("anchor add")
	keys := fs.String("key", "", "root key names, as many as the root threshold")
	waitFlag := fs.String("wait", defaultWait, "how long to wait in all for the new anchor to start and reach the head of the chain")
	spec, err := parseNamed(fs, args)
	if err != nil {
		return err
	}
	waitSeconds, err := parseDuration(*waitFlag)
	if err != nil || waitSeconds == 0 {
		return fmt.Errorf("anchor add: -wait %q: %w", *waitFlag, ErrValue)
	}
	sp, err := parseAnchorSpec(spec)
	if err != nil {
		return err
	}
	l, c, err := e.chainLedger("add")
	if err != nil {
		return err
	}
	s, now := l.State(), e.chainTime(l)
	if err := e.addProblem(s, now, &sp); err != nil {
		return err
	}
	if err := rpcAtIP(c.RPC, addressless(s), &sp.anchor.Endpoint); err != nil {
		return err
	}
	window := s.Params().NotAfterWindow
	if window <= notAfterMargin+addSlack {
		return fmt.Errorf("anchor add: the chain's NotAfter window is too short: %w", ErrValue)
	}
	waitSeconds = min(waitSeconds, window-notAfterMargin-addSlack)
	wait := time.Duration(waitSeconds) * time.Second
	signers, err := e.rootSigners(s, *keys)
	if err != nil {
		return err
	}
	add, err := op.NewAnchors(sp.anchor)
	if err != nil {
		return err
	}
	notAfter := now + waitSeconds + addSlack
	d, err := e.rootDraft(l, op.AnchorSet{Add: add}, notAfter)
	if err != nil {
		return err
	}
	url := serviceURL(&sp.anchor.Endpoint)
	client, _, err := e.pinnedClient(s.ChainID(), &sp.anchor, time.Duration(c.TimeoutSeconds)*time.Second)
	if err != nil {
		return err
	}
	deadline := time.Now().Add(wait)
	err = cosign(client, url, d, &sp.anchor)
	if errors.Is(err, errNotUp) {
		fmt.Fprintf(e.Out, "waiting up to %s for the new anchor at %s to start (writ-anchor init -join, then writ-anchor run)\n", wait.Round(time.Second), url)
	}
	for errors.Is(err, errNotUp) && time.Now().Before(deadline) {
		time.Sleep(readyPoll)
		err = cosign(client, url, d, &sp.anchor)
	}
	client.CloseIdleConnections()
	if err != nil {
		if errors.Is(err, errNotUp) {
			return fmt.Errorf("%w after %s: %w", ErrNotReady, wait.Round(time.Second), err)
		}
		return err
	}
	s, now = l.State(), e.chainTime(l)
	if ctl := s.Control(); ctl.Pending(now) {
		if err := e.newcomerRules(s.ChainID(), &c, &sp.anchor, ctl.Next); err != nil {
			return fmt.Errorf("rules %d from %s are pending: %w", ctl.Next, optext.Stamp(ctl.At), err)
		}
	}
	fmt.Fprintf(e.Out, "co-signed by the new anchor at %s\n", url)
	fmt.Fprint(e.Out, optext.Op(&d.Op, e.nameOf))
	tx, err := e.signRoot(l, d, signers)
	if err != nil {
		return err
	}
	if err := e.introduce(l, &c, tx); err != nil {
		return err
	}
	wait = max(time.Until(deadline), readyPoll).Round(time.Second)
	fmt.Fprintf(e.Out, "waiting up to %s for the new anchor to reach the head of the chain\n", wait)
	if err := e.awaitReady(l, &c, &sp.anchor, wait); err != nil {
		return fmt.Errorf("%w; the operation is not sent and expires at %s", err, optext.Stamp(notAfter))
	}
	at, err := e.sendRoot(l, &c, d, tx)
	if err != nil {
		return err
	}
	fmt.Fprintf(e.Out, "anchor %x %s in block %d; clients find it in the state\n", sp.anchor.Validator[:], e.Paint.Paint(tint.Good, "added"), at)
	return nil
}

func (e *Env) newcomerRules(chainID []byte, c *chainConfig, a *op.Anchor, next uint64) error {
	client, _, err := e.pinnedClient(chainID, a, time.Duration(c.TimeoutSeconds)*time.Second)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	cl, err := chain.NewClient(serviceURL(&a.Endpoint), client, c.MaxAnswerBytes)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), cl.Timeout())
	defer cancel()
	v, err := cl.Rules(ctx)
	switch {
	case err != nil:
		return fmt.Errorf("the new anchor does not report its rules (abci_info in its rpc_methods?): %w: %w", err, ErrValue)
	case v < next:
		return fmt.Errorf("the new anchor implements rules up to %d; update it first: %w", v, ErrValue)
	}
	return nil
}

func (e *Env) anchorRemove(args []string) error {
	fs := newFlags("anchor remove")
	keys := fs.String("key", "", "root key names, as many as the root threshold")
	v, err := parseNamed(fs, args)
	if err != nil {
		return err
	}
	key, err := validator(v)
	if err != nil {
		return err
	}
	l, c, err := e.chainLedger("remove")
	if err != nil {
		return err
	}
	s, now := l.State(), e.chainTime(l)
	cur := s.Control().Anchors
	i := slices.IndexFunc(cur, func(a state.Anchor) bool { return a.Validator == key })
	if i < 0 {
		return fmt.Errorf("validator %x is not an anchor: %w", key[:], ErrValue)
	}
	gone := cur[i]
	rm, err := op.NewValidators(key)
	if err != nil {
		return err
	}
	if s.Version(now) >= 1 && !authz.AnchorChange1(cur, &rm, 0, now) {
		return fmt.Errorf("no mature anchor would stay in the set (%s in the set); wait until one is: %w", time.Duration(authz.AnchorTenure)*time.Second, ErrValue)
	}
	signers, err := e.rootSigners(s, *keys)
	if err != nil {
		return err
	}
	if err := e.liveAfter(l, &c, key); err != nil {
		return err
	}
	d, err := e.rootDraft(l, op.AnchorSet{Remove: rm}, now+s.Params().NotAfterWindow-notAfterMargin)
	if err != nil {
		return err
	}
	fmt.Fprint(e.Out, optext.Op(&d.Op, e.nameOf))
	tx, err := e.signRoot(l, d, signers)
	if err != nil {
		return err
	}
	at, err := e.sendRoot(l, &c, d, tx)
	if err != nil {
		return err
	}
	fmt.Fprintf(e.Out, "anchor %x %s in block %d; it stops and erases its keys two blocks later\n", key[:], e.Paint.Paint(tint.Good, "removed"), at)
	if gone.Endpoint.Port == 0 {
		fmt.Fprintln(e.Out, "it had no address in the state: its address may go from rpc in chain.json")
	}
	return nil
}

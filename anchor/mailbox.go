package anchor

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"io"
	"net/http"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/crn4/writ/anchor/limit"
	"github.com/crn4/writ/invite"
	"github.com/crn4/writ/nodes"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/state"
)

var (
	ErrNoSigner = errors.New("anchor: the key is not a subject or root key in force")
	ErrBusy     = errors.New("anchor: too many invitations")
	ErrNoBox    = errors.New("anchor: no such invitation")
	ErrSlot     = errors.New("anchor: the slot is not writable")
	ErrToken    = errors.New("anchor: wrong invitation token")
	ErrExpiry   = errors.New("anchor: the invitation expiry is out of range")
)

type MailboxConfig struct {
	MaxBoxes int   `json:"max_boxes"`
	MaxWaits int   `json:"max_waits"`
	WaitMS   int64 `json:"wait_ms"`
}

func DefaultMailboxConfig() MailboxConfig {
	return MailboxConfig{MaxBoxes: 64, MaxWaits: 16, WaitMS: 20_000}
}

func (c *MailboxConfig) Validate(serviceMS int64, serviceConns int) error {
	if c.MaxBoxes < 1 || c.MaxBoxes > 1<<12 || c.MaxWaits < 1 || c.MaxWaits >= serviceConns || c.WaitMS < 1 || c.WaitMS >= serviceMS {
		return ErrConfig
	}
	return nil
}

type signer struct {
	id  op.KeyID
	key sig.PublicKey
}

func signersOf(s *state.State, old []signer) []signer {
	var out []signer
	for i := range s.KeyCount() {
		k := s.Key(state.KID(i))
		if k.Dead || k.Role != state.RoleSubject && k.Role != state.RoleRoot {
			continue
		}
		if j, ok := searchSigner(old, &k.ID); ok && nodes.SameKey(&old[j].key, k.Alg, k.Raw()) {
			out = append(out, old[j])
			continue
		}
		p, err := sig.ParsePublicKey(k.Alg, k.Raw())
		if err != nil {
			continue
		}
		out = append(out, signer{id: k.ID, key: p})
	}
	slices.SortFunc(out, func(a, b signer) int { return compareIDs(&a.id, &b.id) })
	return out
}

func compareIDs(a, b *op.KeyID) int {
	for i := range a {
		if a[i] != b[i] {
			return int(a[i]) - int(b[i])
		}
	}
	return 0
}

func searchSigner(list []signer, id *op.KeyID) (int, bool) {
	lo := sort.Search(len(list), func(i int) bool { return compareIDs(&list[i].id, id) >= 0 })
	return lo, lo < len(list) && list[lo].id == *id
}

func findSigner(list []signer, id *op.KeyID) (*sig.PublicKey, bool) {
	i, ok := searchSigner(list, id)
	if !ok {
		return nil, false
	}
	return &list[i].key, true
}

type box struct {
	owner   op.KeyID
	token   invite.Token
	expires time.Time
	slots   [2][invite.Slots][]byte
	closed  bool
	changed chan struct{}
	waiting [2]chan struct{}
}

type mailboxes struct {
	chainID []byte
	cfg     MailboxConfig
	view    *atomic.Pointer[directory]
	recent  func(uint64, *[32]byte) bool
	now     func() time.Time
	mu      sync.Mutex
	boxes   map[invite.Mailbox]*box
	waits   int
}

func newMailboxes(chainID string, cfg MailboxConfig, view *atomic.Pointer[directory], recent func(uint64, *[32]byte) bool) *mailboxes {
	return &mailboxes{chainID: []byte(chainID), cfg: cfg, view: view, recent: recent, now: time.Now, boxes: map[invite.Mailbox]*box{}}
}

func (m *mailboxes) sweepLocked(now time.Time) {
	for id, b := range m.boxes {
		if b.closed || !now.Before(b.expires) {
			m.dropLocked(id, b)
		}
	}
}

func (m *mailboxes) dropLocked(id invite.Mailbox, b *box) {
	b.closed = true
	close(b.changed)
	b.changed = make(chan struct{})
	delete(m.boxes, id)
}

func (m *mailboxes) open(body []byte) (invite.Token, error) {
	var tok invite.Token
	d := m.view.Load()
	if d == nil {
		return tok, ErrNoView
	}
	o, err := invite.DecodeOpen(body)
	if err != nil {
		return tok, err
	}
	id := o.Key.ID()
	key, ok := findSigner(d.signers, &id)
	if !ok {
		return tok, ErrNoSigner
	}
	if !m.recent(o.Height, &o.HeaderHash) {
		return tok, ErrStale
	}
	now := m.now()
	exp := time.Unix(int64(min(o.Expires, 1<<62)), 0)
	if !exp.After(now) || exp.Sub(now) > invite.OpenSlack {
		return tok, ErrExpiry
	}
	if !o.Verify(key, m.chainID) {
		return tok, ErrSignature
	}
	if _, err := io.ReadFull(rand.Reader, tok[:]); err != nil {
		return tok, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sweepLocked(now)
	if b, ok := m.boxes[o.Mailbox]; ok && b.owner != id {
		return tok, ErrSlot
	}
	for bid, b := range m.boxes {
		if b.owner == id {
			m.dropLocked(bid, b)
		}
	}
	if len(m.boxes) >= m.cfg.MaxBoxes {
		return tok, ErrBusy
	}
	m.boxes[o.Mailbox] = &box{owner: id, token: tok, expires: exp, changed: make(chan struct{})}
	return tok, nil
}

func (m *mailboxes) liveLocked(id invite.Mailbox, now time.Time) (*box, error) {
	b, ok := m.boxes[id]
	if !ok {
		return nil, ErrNoBox
	}
	if b.closed || !now.Before(b.expires) {
		m.dropLocked(id, b)
		return nil, ErrNoBox
	}
	return b, nil
}

func hostToken(b *box, s *invite.Slot) bool {
	return subtle.ConstantTimeCompare(b.token[:], s.Token[:]) == 1
}

func (m *mailboxes) put(body []byte) error {
	p, err := invite.DecodePut(body)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	b, err := m.liveLocked(p.Mailbox, m.now())
	if err != nil {
		return err
	}
	if p.Side == invite.HostSide && !hostToken(b, &p.Slot) {
		return ErrToken
	}
	cur := &b.slots[p.Side][p.Index]
	switch {
	case *cur != nil && string(*cur) == string(p.Payload):
		return nil
	case *cur != nil && p.Side == invite.GuestSide:
		m.dropLocked(p.Mailbox, b)
		return ErrNoBox
	case *cur != nil, p.Index > 0 && b.slots[p.Side][p.Index-1] == nil:
		return ErrSlot
	}
	*cur = slices.Clone(p.Payload)
	close(b.changed)
	b.changed = make(chan struct{})
	return nil
}

func (m *mailboxes) close(body []byte) error {
	s, err := invite.DecodeSlot(body)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	b, err := m.liveLocked(s.Mailbox, m.now())
	if err != nil {
		return err
	}
	if !hostToken(b, &s) {
		return ErrToken
	}
	m.dropLocked(s.Mailbox, b)
	return nil
}

func (m *mailboxes) get(ctx context.Context, body []byte) ([]byte, error) {
	s, err := invite.DecodeSlot(body)
	if err != nil {
		return nil, err
	}
	reader := invite.HostSide - s.Side
	deadline := time.NewTimer(time.Duration(m.cfg.WaitMS) * time.Millisecond)
	defer deadline.Stop()
	var mine *box
	var kick chan struct{}
	defer func() {
		if mine != nil {
			m.mu.Lock()
			if mine.waiting[reader] == kick {
				mine.waiting[reader] = nil
				m.waits--
			}
			m.mu.Unlock()
		}
	}()
	for {
		m.mu.Lock()
		if mine != nil && mine.closed {
			m.mu.Unlock()
			return nil, ErrNoBox
		}
		b, err := m.liveLocked(s.Mailbox, m.now())
		if err != nil {
			m.mu.Unlock()
			return nil, err
		}
		if s.Side == invite.GuestSide && !hostToken(b, &s) {
			m.mu.Unlock()
			return nil, ErrToken
		}
		if v := b.slots[s.Side][s.Index]; v != nil {
			m.mu.Unlock()
			return v, nil
		}
		if mine == nil {
			old := b.waiting[reader]
			if old == nil && m.waits >= m.cfg.MaxWaits {
				m.mu.Unlock()
				return nil, ErrBusy
			}
			if old != nil {
				close(old)
			} else {
				m.waits++
			}
			mine, kick = b, make(chan struct{})
			b.waiting[reader] = kick
		}
		changed := b.changed
		m.mu.Unlock()
		select {
		case <-changed:
		case <-kick:
			return nil, nil
		case <-deadline.C:
			return nil, nil
		case <-ctx.Done():
			return nil, nil
		}
	}
}

func (m *mailboxes) serve(w http.ResponseWriter, r *http.Request, bound int64, do func([]byte) ([]byte, error)) {
	body, err := limit.Bytes(r, bound)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	res, err := do(body)
	switch {
	case err == nil && res == nil:
		w.WriteHeader(http.StatusNoContent)
	case err == nil:
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Write(res)
	case errors.Is(err, invite.ErrWire):
		http.Error(w, "bad request", http.StatusBadRequest)
	case errors.Is(err, ErrNoBox):
		http.Error(w, err.Error(), http.StatusGone)
	case errors.Is(err, ErrBusy):
		http.Error(w, err.Error(), http.StatusTooManyRequests)
	case errors.Is(err, ErrNoView):
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
	case errors.Is(err, ErrSlot):
		http.Error(w, err.Error(), http.StatusConflict)
	default:
		http.Error(w, err.Error(), http.StatusForbidden)
	}
}

type reader func(maxBody int64, h http.HandlerFunc) http.HandlerFunc

func (m *mailboxes) routes(mux *http.ServeMux, read reader) {
	route := func(path string, bound int64, do func(*http.Request, []byte) ([]byte, error)) {
		mux.HandleFunc("POST "+path, read(bound, func(w http.ResponseWriter, r *http.Request) {
			m.serve(w, r, bound, func(b []byte) ([]byte, error) { return do(r, b) })
		}))
	}
	route("/invite/open", invite.MaxOpen, func(_ *http.Request, b []byte) ([]byte, error) {
		t, err := m.open(b)
		if err != nil {
			return nil, err
		}
		return t[:], nil
	})
	route("/invite/put", invite.MaxPut, func(_ *http.Request, b []byte) ([]byte, error) { return nil, m.put(b) })
	route("/invite/get", invite.MaxGet, func(r *http.Request, b []byte) ([]byte, error) { return m.get(r.Context(), b) })
	route("/invite/close", invite.MaxGet, func(_ *http.Request, b []byte) ([]byte, error) { return nil, m.close(b) })
}

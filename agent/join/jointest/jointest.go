package jointest

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crn4/writ/bundle"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/draft"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/invite"
	"github.com/crn4/writ/invite/mailbox"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
)

const (
	ChainID   = "writ-test"
	AnchorURL = "https://192.0.2.1:26658"
)

type Box struct {
	mu    sync.Mutex
	slots map[[2]uint8]chan []byte
	gone  chan struct{}
	once  sync.Once
	puts  [2][2]int
	loseS bool
}

func newBox() *Box {
	return &Box{slots: map[[2]uint8]chan []byte{}, gone: make(chan struct{})}
}

func (b *Box) slot(side invite.Side, i uint8) chan []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	k := [2]uint8{uint8(side), i}
	if b.slots[k] == nil {
		b.slots[k] = make(chan []byte, 1)
	}
	return b.slots[k]
}

func (b *Box) Close() { b.once.Do(func() { close(b.gone) }) }

func (b *Box) Puts(side invite.Side, i uint8) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.puts[side][i]
}

func (b *Box) Put(_ context.Context, p *invite.Put) error {
	select {
	case <-b.gone:
		return mailbox.ErrGone
	default:
	}
	b.mu.Lock()
	b.puts[p.Side][p.Index]++
	b.mu.Unlock()
	select {
	case b.slot(p.Side, p.Index) <- append([]byte(nil), p.Payload...):
	default:
		return errors.New("slot taken")
	}
	if b.loseS && p.Side == invite.GuestSide && p.Index == 1 {
		return errors.New("the answer was lost")
	}
	return nil
}

func (b *Box) Get(ctx context.Context, s *invite.Slot) ([]byte, error) {
	slot := b.slot(s.Side, s.Index)
	select {
	case m := <-slot:
		return m, nil
	default:
	}
	select {
	case m := <-slot:
		return m, nil
	case <-b.gone:
		return nil, mailbox.ErrGone
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func Key(t testing.TB) *sig.PrivateKey {
	t.Helper()
	k, err := sig.GenerateKey(sig.Ed25519, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &k
}

func Pub(t testing.TB, k *sig.PrivateKey) op.PubKey {
	t.Helper()
	p := k.Public()
	o, err := op.NewPubKey(p.Alg(), p.AppendBytes(nil))
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func Bundle(t testing.TB, anchor op.PubKey, relay string) []byte {
	t.Helper()
	g := genesis.Genesis{ChainID: ChainID, Time: uint64(time.Now().Unix()), Params: params.Default(), Threshold: 1,
		RootKeys: []genesis.Key{genesis.KeyOf(Pub(t, Key(t)))},
		Anchors:  []genesis.Anchor{{Validator: hex.EncodeToString(Pub(t, Key(t)).Bytes), Freshness: genesis.KeyOf(anchor)}}}
	g.Params.NetworkPrefix = params.ULA{0xfd, 1, 2, 3, 4, 5}
	gj, err := genesis.Marshal(&g)
	if err != nil {
		t.Fatal(err)
	}
	srv := Pub(t, Key(t))
	raw, err := bundle.Marshal(&bundle.Bundle{Version: bundle.Version, Network: "writ", Genesis: gj,
		Anchors: []bundle.Anchor{{URL: AnchorURL, Relay: relay}}, AnchorKeys: []genesis.Key{genesis.KeyOf(anchor)},
		TrustHeight: 42, TrustHash: strings.Repeat("ab", 32),
		Server: bundle.Server{Node: genesis.KeyOf(srv), Endpoint: "192.0.2.7:51820",
			Address: netip.AddrFrom16(dataplane.Address(g.Params.NetworkPrefix, srv.Bytes)).String(), Name: "server.infra.writ.internal"}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

type Owner struct {
	Confirm func(string) string
	Enroll  func(*op.Op)
	Notice  *invite.Notice
	Gone    bool
	Silent  bool
	LoseS   bool
	Garble  bool
	Life    time.Duration
}

type Device func(t invite.Ticket, box *Box, in *bufio.Reader, out io.Writer) (uint64, error)

type Result struct {
	Height  uint64
	Err     error
	Out     string
	Sent    int
	Signed  bool
	HostErr error
	Request invite.Request
}

type terminal struct {
	mu    sync.Mutex
	b     bytes.Buffer
	lines chan struct{}
}

func (w *terminal) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.b.Write(p)
	select {
	case w.lines <- struct{}{}:
	default:
	}
	return len(p), nil
}

func (w *terminal) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.String()
}

var codeLine = regexp.MustCompile(`tell the owner this code: (\d+)`)

func (w *terminal) code(ctx context.Context) string {
	for {
		if m := codeLine.FindStringSubmatch(w.String()); m != nil {
			return m[1]
		}
		select {
		case <-w.lines:
		case <-ctx.Done():
			return ""
		}
	}
}

func Play(t *testing.T, o Owner, dev Device) Result {
	t.Helper()
	anchor := Pub(t, Key(t))
	if o.Life == 0 {
		o.Life = time.Minute
	}
	h, err := invite.NewHost([]byte(ChainID), AnchorURL, anchor, time.Now().Add(o.Life), time.Now, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	tk, err := invite.ParseTicket(h.Ticket().String())
	if err != nil {
		t.Fatal(err)
	}
	b := newBox()
	b.loseS = o.LoseS
	inR, inW := io.Pipe()
	var res Result
	screen := &terminal{lines: make(chan struct{}, 1)}
	hostDone := make(chan error, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	go func() {
		var err error
		defer func() {
			if err != nil {
				b.Close()
			}
			hostDone <- err
		}()
		err = func() error {
			r, err := b.Get(ctx, &invite.Slot{Side: invite.GuestSide})
			if err != nil {
				return err
			}
			got, err := h.Request(r)
			if err != nil {
				return err
			}
			res.Request = got
			e := op.Op{ChainID: []byte(ChainID), Author: Pub(t, Key(t)).ID(), Counter: 3, NotAfter: 100, Kind: op.KindEnroll}
			e.Body.Enroll = op.Enroll{Node: got.Node, WireGuard: got.WireGuard, Name: got.Name, Owner: op.Owner{Personal: true, Subject: e.Author}}
			if o.Enroll != nil {
				o.Enroll(&e)
			}
			lim := params.Default().Limits
			d, err := draft.New(&e, op.KeyID{}, &lim)
			if err != nil {
				return err
			}
			a, err := h.Offer(Bundle(t, anchor, ""), d)
			if err != nil {
				return err
			}
			if err := b.Put(ctx, &invite.Put{Slot: invite.Slot{Side: invite.HostSide}, Payload: a}); err != nil {
				return err
			}
			code := screen.code(ctx)
			if code == "" {
				inW.Close()
				return errors.New("no code shown")
			}
			confirm, err := h.Check(code)
			if err != nil {
				return err
			}
			if o.Confirm != nil {
				confirm = o.Confirm(confirm)
			}
			if o.Silent {
				<-ctx.Done()
				return nil
			}
			io.WriteString(inW, confirm+"\n")
			s, err := b.Get(ctx, &invite.Slot{Side: invite.GuestSide, Index: 1})
			if err != nil {
				return err
			}
			if err := h.Signature(s); err != nil {
				return err
			}
			res.Signed = true
			if o.Gone {
				b.Close()
				return nil
			}
			n := make([]byte, 40)
			if o.Garble {
				rand.Read(n)
			} else if n, err = h.Notice(*o.Notice); err != nil {
				return err
			}
			return b.Put(ctx, &invite.Put{Slot: invite.Slot{Side: invite.HostSide, Index: 1}, Payload: n})
		}()
	}()
	ran := make(chan struct{})
	go func() {
		res.Height, res.Err = dev(tk, b, bufio.NewReader(inR), screen)
		close(ran)
	}()
	select {
	case <-ran:
	case <-time.After(30 * time.Second):
		t.Fatal("join does not end")
	}
	cancel()
	inW.Close()
	b.Close()
	select {
	case res.HostErr = <-hostDone:
	case <-time.After(20 * time.Second):
		t.Fatal("the owner's side did not finish")
	}
	res.Out = screen.String()
	res.Sent = b.Puts(invite.GuestSide, 1)
	return res
}

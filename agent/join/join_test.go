package join

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/crn4/writ/agent/join/jointest"
	"github.com/crn4/writ/invite"
	"github.com/crn4/writ/invite/mailbox"
	"github.com/crn4/writ/op"
)

func flip(c string) string {
	if c[0] == '0' {
		return "1" + c[1:]
	}
	return "0" + c[1:]
}

func TestJoin(t *testing.T) {
	added := &invite.Notice{Outcome: invite.Added, Height: 77}
	for _, c := range []struct {
		name   string
		o      jointest.Owner
		height uint64
		want   error
		saved  int
		sent   int
		fail   bool
	}{
		{"added", jointest.Owner{Notice: added}, 77, nil, 1, 1, false},
		{"refused", jointest.Owner{Notice: &invite.Notice{Outcome: invite.Refused}}, 0, ErrRefused, 1, 1, false},
		{"cancelled after the signature", jointest.Owner{Notice: &invite.Notice{Outcome: invite.Cancelled}}, 0, ErrCancelled, 1, 1, false},
		{"no answer after the signature", jointest.Owner{Gone: true}, 0, ErrUnknown, 1, 1, false},
		{"the package cannot be saved", jointest.Owner{Notice: added}, 0, ErrStopped, 1, 0, true},
		{"the answer to the signature is lost", jointest.Owner{Notice: added, LoseS: true, Gone: true}, 0, ErrUnknown, 1, 1, false},
		{"a garbled notice", jointest.Owner{Garble: true}, 0, ErrUnknown, 1, 1, false},
		{"wrong confirm code", jointest.Owner{Confirm: flip, Notice: added}, 0, invite.ErrCode, 0, 0, false},
		{"empty lines skipped", jointest.Owner{Confirm: func(c string) string { return "\n \n" + c }, Notice: added}, 77, nil, 1, 1, false},
		{"no code before the expiry", jointest.Owner{Silent: true, Life: 3 * time.Second}, 0, invite.ErrExpired, 0, 0, false},
		{"a Replace", jointest.Owner{Enroll: func(o *op.Op) {
			o.Body.Enroll.HasReplace = true
			o.Body.Enroll.Replace = op.Replace{Node: op.FactRef{Author: o.Author, Counter: 1}}
		}, Notice: added}, 0, invite.ErrForeign, 0, 0, false},
		{"another node key", jointest.Owner{Enroll: func(o *op.Op) { o.Body.Enroll.Node.Bytes = bytes.Repeat([]byte{1}, 32) }, Notice: added}, 0, invite.ErrForeign, 0, 0, false},
		{"another WireGuard key", jointest.Owner{Enroll: func(o *op.Op) { o.Body.Enroll.WireGuard[0] ^= 1 }, Notice: added}, 0, invite.ErrForeign, 0, 0, false},
		{"another name", jointest.Owner{Enroll: func(o *op.Op) { o.Body.Enroll.Name = []byte("other") }, Notice: added}, 0, invite.ErrForeign, 0, 0, false},
		{"another chain", jointest.Owner{Enroll: func(o *op.Op) { o.ChainID = []byte("writ-other") }, Notice: added}, 0, invite.ErrForeign, 0, 0, false},
		{"another kind", jointest.Owner{Enroll: func(o *op.Op) {
			o.Kind = op.KindRetire
			o.Body.Retire = op.Retire{Node: op.FactRef{Author: o.Author, Counter: 1}}
		}, Notice: added}, 0, invite.ErrForeign, 0, 0, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			saved := 0
			r := jointest.Play(t, c.o, func(tk invite.Ticket, b *jointest.Box, in *bufio.Reader, out io.Writer) (uint64, error) {
				dev := jointest.Key(t)
				req := invite.Request{Node: jointest.Pub(t, dev), Name: []byte("box"), Platform: invite.Linux}
				copy(req.WireGuard[:], bytes.Repeat([]byte{7}, 32))
				j := &Join{Ticket: tk, Request: req, Key: dev, Box: b, Codes: Terminal(in, out), Out: out, Now: time.Now, Rand: rand.Reader,
					Save: func(*invite.Offer) error {
						saved++
						if b.Puts(invite.GuestSide, 1) != 0 {
							t.Error("saved after the signature was sent")
						}
						if c.fail {
							return errors.New("disk full")
						}
						return nil
					}}
				return j.Run(context.Background())
			})
			if !errors.Is(r.Err, c.want) || c.want == nil && r.Err != nil {
				t.Fatalf("got %v, want %v\n%s", r.Err, c.want, r.Out)
			}
			if r.Signed != (c.sent == 1) {
				t.Fatalf("the owner's side signed %v", r.Signed)
			}
			if c.want != nil && c.want != ErrUnknown && c.want != ErrRefused && c.want != ErrCancelled && !errors.Is(r.Err, ErrStopped) {
				t.Fatalf("%v is not reported as stopped before the signature", r.Err)
			}
			if r.Height != c.height || saved != c.saved || r.Sent != c.sent {
				t.Fatalf("height %d saved %d signatures sent %d", r.Height, saved, r.Sent)
			}
			if c.sent == 0 && strings.Contains(r.Out, "signed") {
				t.Fatalf("claims a signature:\n%s", r.Out)
			}
		})
	}
}

type closedBox struct{}

func (closedBox) Put(context.Context, *invite.Put) error { return mailbox.ErrGone }

func (closedBox) Get(context.Context, *invite.Slot) ([]byte, error) { return nil, mailbox.ErrGone }

func TestAClosedBoxStops(t *testing.T) {
	h, err := invite.NewHost([]byte(jointest.ChainID), jointest.AnchorURL, jointest.Pub(t, jointest.Key(t)), time.Now().Add(time.Minute), time.Now, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tk, _ := invite.ParseTicket(h.Ticket().String())
	dev := jointest.Key(t)
	j := &Join{Ticket: tk, Request: invite.Request{Node: jointest.Pub(t, dev), Name: []byte("box"), Platform: invite.Linux}, Key: dev, Box: closedBox{},
		Codes: Terminal(bufio.NewReader(strings.NewReader("")), io.Discard), Out: io.Discard, Save: func(*invite.Offer) error { return nil }, Now: time.Now, Rand: rand.Reader}
	if _, err := j.Run(context.Background()); !errors.Is(err, ErrStopped) {
		t.Fatal(err)
	}
}

func TestCancelBeforeTheSignature(t *testing.T) {
	r := jointest.Play(t, jointest.Owner{Notice: &invite.Notice{Outcome: invite.Added, Height: 9}}, func(tk invite.Ticket, b *jointest.Box, in *bufio.Reader, out io.Writer) (uint64, error) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		dev := jointest.Key(t)
		j := &Join{Ticket: tk, Request: invite.Request{Node: jointest.Pub(t, dev), Name: []byte("box"), Platform: invite.Linux}, Key: dev, Box: b,
			Codes: Terminal(in, out), Out: out, Now: time.Now, Rand: rand.Reader, Save: func(*invite.Offer) error { cancel(); return nil }}
		return j.Run(ctx)
	})
	if !errors.Is(r.Err, ErrStopped) || r.Sent != 0 {
		t.Fatalf("%v, %d signatures sent", r.Err, r.Sent)
	}
}

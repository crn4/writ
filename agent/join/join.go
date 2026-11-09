package join

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/crn4/writ/invite"
	"github.com/crn4/writ/invite/mailbox"
	"github.com/crn4/writ/optext"
	"github.com/crn4/writ/sig"
)

const BoxGrace = 45 * time.Second

var (
	ErrStopped   = errors.New("join: stopped before the device signed; nothing was sent to the network")
	ErrRefused   = errors.New("join: the owner's side reports the Enroll refused")
	ErrCancelled = errors.New("join: the owner cancelled the invitation")
	ErrUnknown   = errors.New("join: the device signed, but no answer came; the outcome is unknown")
	errNoInput   = errors.New("join: no code was typed")
)

type Box interface {
	Put(ctx context.Context, p *invite.Put) error
	Get(ctx context.Context, s *invite.Slot) ([]byte, error)
}

type Join struct {
	Ticket  invite.Ticket
	Request invite.Request
	Key     *sig.PrivateKey
	Box     Box
	Codes   func(ctx context.Context, device, host string) (string, error)
	Out     io.Writer
	Save    func(*invite.Offer) error
	Now     func() time.Time
	Rand    io.Reader
}

func (j *Join) at(side invite.Side, i uint8) *invite.Slot {
	s := invite.Slot{Mailbox: j.Ticket.Mailbox(), Side: side, Index: i}
	return &s
}

func (j *Join) Run(base context.Context) (uint64, error) {
	g, hello, err := invite.NewGuest(j.Ticket, j.Request, j.Now, j.Rand)
	if err != nil {
		return 0, errors.Join(ErrStopped, err)
	}
	defer g.Close()
	expires := time.Unix(int64(j.Ticket.Expires), 0)
	ctx, cancel := context.WithDeadline(base, expires)
	defer cancel()
	if err := j.Box.Put(ctx, &invite.Put{Slot: *j.at(invite.GuestSide, 0), Payload: hello}); err != nil {
		return 0, stopped(err)
	}
	fmt.Fprintln(j.Out, "waiting for the owner…")
	a, err := j.Box.Get(ctx, j.at(invite.HostSide, 0))
	if err != nil {
		return 0, stopped(err)
	}
	if err := g.Offer(a); err != nil {
		return 0, errors.Join(ErrStopped, err)
	}
	code, err := j.Codes(ctx, g.Code(), g.HostCode())
	if err != nil {
		return 0, stopped(err)
	}
	o, err := g.Confirm(code)
	if err != nil {
		return 0, errors.Join(ErrStopped, err)
	}
	fmt.Fprintf(j.Out, "network %s\n%s", o.Network.Name, optext.Op(&o.Op, optext.Key))
	if err := j.Save(&o); err != nil {
		return 0, errors.Join(ErrStopped, err)
	}
	if err := ctx.Err(); err != nil {
		return 0, stopped(err)
	}
	s, err := g.Sign(j.Key, j.Rand)
	if err != nil {
		return 0, errors.Join(ErrStopped, err)
	}
	if err := j.Box.Put(ctx, &invite.Put{Slot: *j.at(invite.GuestSide, 1), Payload: s}); err != nil {
		return 0, errors.Join(ErrUnknown, err)
	}
	fmt.Fprintln(j.Out, "signed; waiting for the network…")
	wait, done := context.WithDeadline(base, expires.Add(BoxGrace+5*time.Second))
	defer done()
	msg, err := j.Box.Get(wait, j.at(invite.HostSide, 1))
	if err != nil {
		return 0, errors.Join(ErrUnknown, err)
	}
	n, err := g.Notice(msg)
	if err != nil {
		return 0, errors.Join(ErrUnknown, err)
	}
	switch n.Outcome {
	case invite.Added:
		return n.Height, nil
	case invite.Refused:
		return 0, ErrRefused
	}
	return 0, ErrCancelled
}

func stopped(err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		err = invite.ErrExpired
	}
	if errors.Is(err, mailbox.ErrGone) {
		err = errors.New("join: the invitation is closed on the anchor")
	}
	return errors.Join(ErrStopped, err)
}

func Terminal(in *bufio.Reader, out io.Writer) func(context.Context, string, string) (string, error) {
	return func(ctx context.Context, device, _ string) (string, error) {
		fmt.Fprintf(out, "tell the owner this code: %s\nthe code the owner's computer shows: ", device)
		type answer struct {
			line string
			err  error
		}
		got := make(chan answer, 1)
		go func() {
			for {
				line, err := in.ReadString('\n')
				if line = strings.TrimSpace(line); line != "" || err != nil {
					got <- answer{line, err}
					return
				}
			}
		}()
		select {
		case <-ctx.Done():
			fmt.Fprintln(out)
			return "", ctx.Err()
		case a := <-got:
			if a.err != nil && a.line == "" {
				return "", errors.Join(errNoInput, a.err)
			}
			return a.line, nil
		}
	}
}

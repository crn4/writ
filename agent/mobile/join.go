package mobile

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/crn4/writ/agent/join"
	"github.com/crn4/writ/agent/keys"
	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/invite"
	"github.com/crn4/writ/invite/mailbox"
)

const (
	PackageFile     = "package.json"
	invitationsFile = "invitations"
	boxTimeout      = 30 * time.Second
)

var (
	ErrSetUp       = errors.New("mobile: this phone already has a network package; remove it to join another network")
	ErrNotPersonal = errors.New("mobile: the owner offered an Enroll that is not a personal device of the owner")
	ErrJoinState   = errors.New("mobile: the join is not waiting for the owner's code")
	ErrName        = errors.New("mobile: the name must be 1-63 of a-z, 0-9 and -")
	ErrPlatform    = errors.New("mobile: only a phone joins through the phone core")
)

type JoinResult struct {
	Outcome  string `json:"outcome"`
	Height   uint64 `json:"height,omitempty"`
	NotAfter uint64 `json:"not_after,omitempty"`
	Network  string `json:"network,omitempty"`
}

type Joining struct {
	dir      string
	cancel   context.CancelFunc
	device   chan string
	host     string
	owner    chan string
	done     chan struct{}
	once     sync.Once
	height   uint64
	err      error
	notAfter uint64
	network  string
	wrote    bool
}

func JoinStart(parent context.Context, dir, ticket string, rawKeys []byte, name string, platform invite.Platform) (*Joining, string, error) {
	return joinStart(parent, dir, ticket, rawKeys, name, platform, func(t invite.Ticket) (join.Box, error) { return mailbox.New(t, boxTimeout, time.Now) })
}

func joinStart(parent context.Context, dir, ticket string, rawKeys []byte, name string, platform invite.Platform, open func(invite.Ticket) (join.Box, error)) (*Joining, string, error) {
	t, err := invite.ParseTicket(ticket)
	if err != nil {
		return nil, "", err
	}
	now := time.Now()
	if err := join.Fresh(t, now); err != nil {
		return nil, "", err
	}
	k, err := keys.Parse(rawKeys)
	if err != nil {
		return nil, "", err
	}
	if !codec.ValidLabel([]byte(name)) {
		return nil, "", ErrName
	}
	if !platform.Phone() {
		return nil, "", ErrPlatform
	}
	if _, err := os.Lstat(filepath.Join(dir, PackageFile)); !errors.Is(err, os.ErrNotExist) {
		return nil, "", errors.Join(ErrSetUp, err)
	}
	if err := join.MarkUsed(filepath.Join(dir, invitationsFile), t, now); err != nil {
		return nil, "", err
	}
	box, err := open(t)
	if err != nil {
		return nil, "", err
	}
	ctx, cancel := context.WithCancel(parent)
	j := &Joining{dir: dir, cancel: cancel, device: make(chan string, 1), owner: make(chan string, 1), done: make(chan struct{})}
	run := &join.Join{Ticket: t, Request: invite.Request{Node: k.NodePublic(), WireGuard: k.WireGuardPublic(), Name: []byte(name), Platform: platform},
		Key: &k.Node, Box: box, Out: io.Discard, Now: time.Now, Rand: rand.Reader, Codes: j.codes, Save: j.save}
	go func() {
		defer close(j.done)
		j.height, j.err = run.Run(ctx)
		if c, ok := box.(interface{ Release() }); ok {
			c.Release()
		}
		if discard(j.err, j.wrote) {
			os.Remove(filepath.Join(dir, PackageFile))
		}
	}()
	select {
	case code := <-j.device:
		return j, code, nil
	case <-j.done:
		cancel()
		return nil, "", j.err
	}
}

func discard(err error, wrote bool) bool {
	return errors.Is(err, join.ErrCancelled) || errors.Is(err, join.ErrStopped) && wrote
}

func (j *Joining) codes(ctx context.Context, device, host string) (string, error) {
	j.host = host
	j.device <- device
	select {
	case code := <-j.owner:
		return code, nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

func (j *Joining) save(o *invite.Offer) error {
	if !o.Op.Body.Enroll.Owner.Personal {
		return ErrNotPersonal
	}
	j.notAfter, j.network = o.Op.NotAfter, o.Network.Name
	if err := join.WriteNew(filepath.Join(j.dir, PackageFile), o.Bundle, 0o600); err != nil {
		return err
	}
	j.wrote = true
	return nil
}

func (j *Joining) HostCode() string { return j.host }

func (j *Joining) Confirm(code string) (JoinResult, error) {
	sent := false
	j.once.Do(func() {
		j.owner <- code
		sent = true
	})
	if !sent {
		return JoinResult{}, ErrJoinState
	}
	<-j.done
	j.cancel()
	r := JoinResult{Height: j.height, NotAfter: j.notAfter, Network: j.network}
	switch {
	case j.err == nil:
		r.Outcome = "added"
	case errors.Is(j.err, join.ErrRefused):
		r.Outcome = "refused"
	case errors.Is(j.err, join.ErrUnknown):
		r.Outcome = "unknown"
	case errors.Is(j.err, join.ErrCancelled):
		r.Outcome = "cancelled"
	default:
		return JoinResult{}, j.err
	}
	return r, nil
}

func (j *Joining) Cancel() {
	j.once.Do(func() {})
	j.cancel()
	<-j.done
}

package mailbox

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/invite"
	"github.com/crn4/writ/sig"
)

var (
	ErrGone = errors.New("mailbox: the invitation is closed on the anchor")
	ErrBusy = errors.New("mailbox: the anchor has too many invitations; try again later")
)

type Client struct {
	base string
	http *http.Client
}

func New(t invite.Ticket, timeout time.Duration, now func() time.Time) (*Client, error) {
	key, err := sig.ParsePublicKey(t.Anchor.Alg, t.Anchor.Bytes)
	if err != nil {
		return nil, err
	}
	anchors := []fresh.Anchor{{ID: t.Anchor.ID(), Key: key}}
	return WithTLS(t.URL, timeout, anchortls.Client(t.ChainID, func() ([]fresh.Anchor, error) { return anchors, nil }, now)), nil
}

func WithTLS(url string, timeout time.Duration, tc *tls.Config) *Client {
	return &Client{base: strings.TrimSuffix(url, "/"), http: &http.Client{Timeout: timeout, Transport: &http.Transport{TLSClientConfig: tc}, CheckRedirect: refuseRedirect}}
}

func (c *Client) Release() { c.http.CloseIdleConnections() }

func refuseRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

func (c *Client) post(ctx context.Context, path string, body []byte, max int64) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	res, err := c.http.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, max+1))
	if err != nil {
		return 0, nil, err
	}
	if int64(len(b)) > max {
		return 0, nil, fmt.Errorf("mailbox: answer over %d bytes", max)
	}
	return res.StatusCode, b, nil
}

func status(code int, b []byte) error {
	switch code {
	case http.StatusOK, http.StatusNoContent:
		return nil
	case http.StatusGone:
		return ErrGone
	case http.StatusTooManyRequests:
		return ErrBusy
	}
	msg := strings.Map(func(r rune) rune {
		if r < ' ' || r > '~' {
			return -1
		}
		return r
	}, string(b[:min(len(b), 200)]))
	return fmt.Errorf("mailbox: the anchor answered %d: %s", code, strings.TrimSpace(msg))
}

func (c *Client) Open(ctx context.Context, o *invite.Open) (invite.Token, error) {
	var t invite.Token
	code, b, err := c.post(ctx, "/invite/open", o.Append(nil), 512)
	if err != nil {
		return t, err
	}
	if err := status(code, b); err != nil {
		return t, err
	}
	if code != http.StatusOK || len(b) != len(t) {
		return t, fmt.Errorf("mailbox: the anchor gave no token")
	}
	copy(t[:], b)
	return t, nil
}

func (c *Client) Put(ctx context.Context, p *invite.Put) error {
	code, b, err := c.post(ctx, "/invite/put", p.Append(nil), 512)
	if err != nil {
		return err
	}
	return status(code, b)
}

func (c *Client) Close(ctx context.Context, s *invite.Slot) error {
	code, b, err := c.post(ctx, "/invite/close", s.Append(nil), 512)
	if err != nil {
		return err
	}
	return status(code, b)
}

func (c *Client) Get(ctx context.Context, s *invite.Slot) ([]byte, error) {
	for {
		start := time.Now()
		code, b, err := c.post(ctx, "/invite/get", s.Append(nil), invite.MaxMessage)
		var ne net.Error
		switch {
		case err != nil && ctx.Err() == nil && errors.As(err, &ne) && ne.Timeout():
		case err != nil:
			return nil, err
		case code == http.StatusOK:
			return b, nil
		case code != http.StatusNoContent && code != http.StatusTooManyRequests:
			return nil, status(code, b)
		}
		if time.Since(start) < time.Second {
			select {
			case <-ctx.Done():
			case <-time.After(time.Second):
			}
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
}

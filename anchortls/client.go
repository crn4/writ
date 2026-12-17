package anchortls

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/crn4/writ/op"
)

const DefaultMaxHeader = 16 << 10

var (
	ErrTooLong = errors.New("anchortls: the answer is longer than allowed")
	ErrStatus  = errors.New("anchortls: the anchor answered")
)

type Options struct {
	Dial          func(ctx context.Context, network, addr string) (net.Conn, error)
	Timeout       time.Duration
	HeaderTimeout time.Duration
	MaxHeader     int64
	IdleConns     int
	MaxConns      int
	IdleTimeout   time.Duration
}

func NewClient(tc *tls.Config, o Options) *http.Client {
	if o.MaxHeader <= 0 {
		o.MaxHeader = DefaultMaxHeader
	}
	tr := &http.Transport{TLSClientConfig: tc, DialContext: o.Dial, ResponseHeaderTimeout: o.HeaderTimeout, MaxResponseHeaderBytes: o.MaxHeader,
		MaxIdleConnsPerHost: o.IdleConns, MaxConnsPerHost: o.MaxConns, IdleConnTimeout: o.IdleTimeout}
	return &http.Client{Transport: tr, Timeout: o.Timeout, CheckRedirect: refuseRedirect}
}

func WithTimeout(c *http.Client, d time.Duration) *http.Client {
	return &http.Client{Transport: c.Transport, Timeout: d, CheckRedirect: refuseRedirect}
}

func CheckStatus(c *http.Client) *http.Client {
	return &http.Client{Transport: statusChecked{c.Transport}, Timeout: c.Timeout, CheckRedirect: refuseRedirect}
}

type statusChecked struct{ rt http.RoundTripper }

func (s statusChecked) RoundTrip(r *http.Request) (*http.Response, error) {
	res, err := s.rt.RoundTrip(r)
	if err != nil || res.StatusCode == http.StatusOK {
		return res, err
	}
	res.Body.Close()
	return nil, fmt.Errorf("%w %d %s", ErrStatus, res.StatusCode, http.StatusText(res.StatusCode))
}

func WithBound(tc *tls.Config, record func(op.KeyID)) *tls.Config {
	tc = tc.Clone()
	verify := tc.VerifyConnection
	tc.VerifyConnection = func(cs tls.ConnectionState) error {
		if err := verify(cs); err != nil {
			return err
		}
		b, err := Bound(cs.PeerCertificates[0])
		record(b.Anchor)
		return err
	}
	return tc
}

func PostRead(ctx context.Context, c *http.Client, url, contentType string, body []byte, limit int64) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", contentType)
	req.Header["Idempotency-Key"] = nil
	res, err := c.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, res.StatusCode, nil
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return nil, res.StatusCode, err
	}
	if int64(len(b)) > limit {
		return nil, res.StatusCode, fmt.Errorf("%w: over %d bytes", ErrTooLong, limit)
	}
	return b, res.StatusCode, nil
}

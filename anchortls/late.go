package anchortls

import (
	"crypto/tls"
	"crypto/x509"
	"slices"
	"sync"
	"time"

	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/op"
)

type Late struct {
	chainID []byte
	now     func() time.Time
	mu      sync.Mutex
	keys    []fresh.Anchor
	seen    []*x509.Certificate
	bound   []op.KeyID
}

func NewLate(chainID []byte, now func() time.Time) *Late {
	return &Late{chainID: chainID, now: now}
}

func (l *Late) Config() *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return ErrCert
			}
			cert := cs.PeerCertificates[0]
			b, err := Bound(cert)
			if err != nil {
				return err
			}
			l.mu.Lock()
			defer l.mu.Unlock()
			if !slices.Contains(l.bound, b.Anchor) {
				l.bound = append(l.bound, b.Anchor)
			}
			if l.keys == nil {
				l.seen = append(l.seen, cert)
				return nil
			}
			return Verify(cert, l.chainID, l.keys, l.now())
		},
	}
}

func (l *Late) Bound() []op.KeyID {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.bound)
}

func (l *Late) Settle(keys []fresh.Anchor) error {
	if len(keys) == 0 {
		return ErrAnchor
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.keys = keys
	for _, c := range l.seen {
		if err := Verify(c, l.chainID, keys, l.now()); err != nil {
			return err
		}
	}
	l.seen = nil
	return nil
}

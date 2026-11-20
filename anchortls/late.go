package anchortls

import (
	"crypto/tls"
	"crypto/x509"
	"sync"
	"time"

	"github.com/crn4/writ/fresh"
)

type Late struct {
	chainID []byte
	now     func() time.Time
	mu      sync.Mutex
	keys    []fresh.Anchor
	seen    []*x509.Certificate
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
			if _, err := Bound(cert); err != nil {
				return err
			}
			l.mu.Lock()
			defer l.mu.Unlock()
			if l.keys == nil {
				l.seen = append(l.seen, cert)
				return nil
			}
			return Verify(cert, l.chainID, l.keys, l.now())
		},
	}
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

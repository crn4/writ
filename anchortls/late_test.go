package anchortls

import (
	"crypto/tls"
	"crypto/x509"
	"slices"
	"testing"
	"time"

	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

func TestLate(t *testing.T) {
	chain := []byte("join")
	anchors := map[string]anchor{}
	of := func(name string) anchor {
		if a, ok := anchors[name]; ok {
			return a
		}
		a := newAnchor(t, sig.Ed25519)
		anchors[name] = a
		return a
	}
	certOf := func(name string) *x509.Certificate {
		a := of(name)
		c := a.cert(t, chain, time.Hour)
		x, err := x509.ParseCertificate(c.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	verify := func(l *Late, c *x509.Certificate) error {
		return l.Config().VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{c}})
	}
	for _, c := range []struct {
		name    string
		before  []string
		keys    []string
		after   string
		settled bool
		later   bool
	}{
		{"the source is an anchor of the snapshot", []string{"a"}, []string{"a", "b"}, "a", true, true},
		{"the source is not", []string{"x"}, []string{"a", "b"}, "a", false, true},
		{"one of two connections is not", []string{"a", "x"}, []string{"a"}, "a", false, true},
		{"a stranger after the snapshot", []string{"a"}, []string{"a"}, "x", true, false},
		{"no anchors", []string{"a"}, nil, "a", false, false},
		{"no anchors and no connection yet", nil, nil, "a", false, false},
	} {
		l := NewLate(chain, func() time.Time { return now })
		for _, b := range c.before {
			if err := verify(l, certOf(b)); err != nil {
				t.Fatalf("%s: before the snapshot: %v", c.name, err)
			}
		}
		var keys []fresh.Anchor
		for _, k := range c.keys {
			a := of(k)
			keys = append(keys, a.public())
		}
		var want []op.KeyID
		for _, b := range c.before {
			a := of(b)
			if id := a.public().ID; !slices.Contains(want, id) {
				want = append(want, id)
			}
		}
		if got := l.Bound(); !slices.Equal(got, want) {
			t.Fatalf("%s: bound %v, want %v", c.name, got, want)
		}
		if err := l.Settle(keys); (err == nil) != c.settled {
			t.Fatalf("%s: settle %v", c.name, err)
		}
		if !c.settled {
			continue
		}
		if err := verify(l, certOf(c.after)); (err == nil) != c.later {
			t.Fatalf("%s: after the snapshot: %v", c.name, err)
		}
	}
}

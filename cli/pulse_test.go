package cli

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/sig"
)

const pulseAt = genesisTime + 100

const slow = 200 * time.Millisecond

type pulser struct {
	t     *testing.T
	chain []byte
	keys  []sig.PrivateKey
	ids   []fresh.Signed
}

func newPulser(t *testing.T, s *shell, names []string) *pulser {
	t.Helper()
	g := s.ledger().Genesis()
	p := &pulser{t: t, chain: []byte(g.ChainID)}
	for _, n := range names {
		k, err := s.e.private(n)
		if err != nil {
			t.Fatal(err)
		}
		pub, err := s.e.public(n)
		if err != nil {
			t.Fatal(err)
		}
		p.keys = append(p.keys, k)
		p.ids = append(p.ids, fresh.Signed{Anchor: pub.ID()})
	}
	return p
}

func (p *pulser) pulse(height uint64, signers ...int) fresh.Pulse {
	p.t.Helper()
	return p.pulseOf(height, pulseAt, signers...)
}

func (p *pulser) pulseOf(height, at uint64, signers ...int) fresh.Pulse {
	p.t.Helper()
	out := fresh.Pulse{Height: height, Hash: [32]byte{byte(height)}}
	for _, i := range signers {
		s, err := p.keys[i].Sign(rand.Reader, fresh.AppendPulseMessage(nil, p.chain, height, &out.Hash, at))
		if err != nil {
			p.t.Fatal(err)
		}
		out.Sigs = append(out.Sigs, fresh.Signed{Anchor: p.ids[i].Anchor, Time: at, Sig: s})
	}
	slices.SortFunc(out.Sigs, func(a, b fresh.Signed) int { return bytes.Compare(a.Anchor[:], b.Anchor[:]) })
	return out
}

func (p *pulser) serve(i int, sv served) string {
	p.t.Helper()
	return p.start(i, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(io.LimitReader(r.Body, 1<<10))
		if err != nil || r.URL.Path != "/fresh" {
			http.NotFound(w, r)
			return
		}
		_, nonce, err := fresh.DecodeAnyRequest(b)
		if err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if sv.asked != nil {
			sv.asked.Add(1)
		}
		if sv.hang > 0 {
			select {
			case <-time.After(sv.hang):
			case <-r.Context().Done():
				return
			}
		}
		a := fresh.Answer{Anchor: p.ids[i].Anchor, Pulse: sv.pulse, Clock: pulseAt}
		if sv.clock > 0 {
			a.Clock = sv.clock
		}
		d := a.Pulse.Digest()
		if a.Sig, err = p.keys[i].Sign(rand.Reader, fresh.AppendAnswerMessage(nil, p.chain, &nonce, &d, a.Clock)); err != nil {
			http.Error(w, "sign", http.StatusInternalServerError)
			return
		}
		w.Write(a.Append(nil))
	}))
}

func (p *pulser) redirect(i int, to string) string {
	p.t.Helper()
	return p.start(i, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, to+"/fresh", http.StatusTemporaryRedirect)
	}))
}

func (p *pulser) start(i int, h http.Handler) string {
	p.t.Helper()
	srv := httptest.NewUnstartedServer(h)
	cert, err := anchortls.New(&p.keys[i], p.ids[i].Anchor, p.chain, time.Now(), time.Now().Add(time.Hour), rand.Reader)
	if err != nil {
		p.t.Fatal(err)
	}
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	p.t.Cleanup(srv.Close)
	return srv.URL
}

type served struct {
	pulse    fresh.Pulse
	hang     time.Duration
	redirect bool
	clock    uint64
	as       int
	asked    *atomic.Int32
}

func TestPulseFromSeveralAnchors(t *testing.T) {
	names := []string{"a0", "a1", "a2", "a3"}
	all := []int{0, 1, 2, 3}
	for _, tc := range []struct {
		name    string
		answers func(p *pulser) []served
		want    uint64
		climbTo uint64
		err     error
		within  time.Duration
	}{
		{name: "every anchor answers", want: pulseAt, answers: func(p *pulser) []served {
			h := p.pulse(1, all...)
			return []served{{pulse: h}, {pulse: h}, {pulse: h}, {pulse: h}}
		}},
		{name: "an anchor invents a height signed by itself alone", want: pulseAt, answers: func(p *pulser) []served {
			h := p.pulse(1, 0, 1, 2)
			return []served{{pulse: p.pulse(1000, 3)}, {pulse: h, hang: slow}, {pulse: h, hang: slow}, {pulse: h, hang: slow}}
		}},
		{name: "an anchor invents a height signed by a third", want: pulseAt, answers: func(p *pulser) []served {
			h := p.pulse(1, all...)
			return []served{{pulse: p.pulse(1000, 0, 1)}, {pulse: h, hang: slow}, {pulse: h, hang: slow}, {pulse: h, hang: slow}}
		}},
		{name: "two anchors hang", want: pulseAt, within: 500 * time.Millisecond, answers: func(p *pulser) []served {
			h := p.pulse(1, all...)
			return []served{{pulse: h, hang: time.Minute}, {pulse: h, hang: time.Minute}, {pulse: h}, {pulse: h}}
		}},
		{name: "three anchors hang", err: ErrNoPulse, within: 4 * time.Second, answers: func(p *pulser) []served {
			h := p.pulse(1, all...)
			return []served{{pulse: h, hang: time.Minute}, {pulse: h, hang: time.Minute}, {pulse: h, hang: time.Minute}, {pulse: h}}
		}},
		{name: "one anchor alone is not enough", err: ErrNoPulse, within: 500 * time.Millisecond, answers: func(p *pulser) []served {
			return []served{{pulse: p.pulse(1, all...)}}
		}},
		{name: "one anchor at two addresses counts once", err: ErrNoPulse, answers: func(p *pulser) []served {
			h := p.pulse(1, all...)
			return []served{{pulse: h}, {pulse: h, as: 1}}
		}},
		{name: "an old pulse beside an honest one does not move the time back", want: pulseAt, answers: func(p *pulser) []served {
			old := p.pulseOf(1, pulseAt-1000, all...)
			return []served{{pulse: old, clock: pulseAt - 1000}, {pulse: p.pulse(1, all...)}}
		}},
		{name: "a pulse far behind its anchor's clock does not count", err: ErrNoPulse, answers: func(p *pulser) []served {
			h := p.pulse(1, all...)
			return []served{{pulse: h, clock: pulseAt + 1000}, {pulse: h}}
		}},
		{name: "a fast anchor far behind its clock does not block the others", want: pulseAt, answers: func(p *pulser) []served {
			h := p.pulse(1, all...)
			return []served{{pulse: h, clock: pulseAt + 1000}, {pulse: h, hang: slow}, {pulse: h, hang: slow}, {pulse: h, hang: slow}}
		}},
		{name: "coverage lost by the climb is not enough", climbTo: 2, err: ErrNoPulse, answers: func(p *pulser) []served {
			return []served{{pulse: p.pulse(2, 0, 1, 2)}, {pulse: p.pulse(1, all...)}}
		}},
		{name: "a pulse signed by more than two thirds ahead is climbed to", climbTo: 2, err: ErrNoPulse, answers: func(p *pulser) []served {
			h := p.pulse(2, 0, 1, 2)
			return []served{{pulse: h}, {pulse: h}, {pulse: h}, {pulse: h}}
		}},
		{name: "a redirect is not followed", err: ErrNoPulse, answers: func(p *pulser) []served {
			h := p.pulse(1, all...)
			return []served{{pulse: h, redirect: true}, {pulse: h}}
		}},
		{name: "a pulse that only a newer anchor set can verify is climbed to", climbTo: 2, err: ErrNoPulse, answers: func(p *pulser) []served {
			h := p.pulse(2, 0, 1)
			return []served{{pulse: h}, {pulse: h}}
		}},
		{name: "an invented height beside honest answers above the home is not climbed to", climbTo: 2, err: ErrNoPulse, answers: func(p *pulser) []served {
			h := p.pulse(2, 0, 1)
			return []served{{pulse: p.pulse(1000, 3)}, {pulse: h}, {pulse: h}}
		}},
		{name: "only the inventing anchor answers", climbTo: 1000, err: ErrNoPulse, answers: func(p *pulser) []served {
			return []served{{pulse: p.pulse(1000, 3)}, {pulse: p.pulse(1, all...)}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newShell(t, names...)
			if err := os.RemoveAll(s.e.Config.Dev()); err != nil {
				t.Fatal(err)
			}
			s.run(fmt.Sprintf("dev init -root root-key -anchor a0,a1,a2,a3 -time %d", genesisTime))
			p := newPulser(t, s, names)
			var urls []string
			for i, a := range tc.answers(p) {
				if a.as > 0 {
					i = a.as - 1
				}
				u := p.serve(i, a)
				if a.redirect {
					u = p.redirect(i, u)
				}
				urls = append(urls, u)
			}
			rpc, err := json.Marshal(urls)
			if err != nil {
				t.Fatal(err)
			}
			f := s.asChain(t, fmt.Sprintf(`{"rpc": %s, "trust_period_seconds": 600, "timeout_seconds": 2, "max_lag_seconds": 60, "poll_ms": 10, "anchor_timeout_ms": 700}`, rpc))
			l := s.ledger()
			if err := l.ApplyAt(1, nil, genesisTime+1); err != nil {
				t.Fatal(err)
			}
			c, err := s.e.chainConfig()
			if err != nil {
				t.Fatal(err)
			}
			f.links, f.need = nil, 0
			start := time.Now()
			got, err := s.e.pulseNow(l, &c)
			if took := time.Since(start); tc.within > 0 && took > tc.within {
				t.Fatalf("took %s", took)
			}
			if !errors.Is(err, tc.err) || got != tc.want {
				t.Fatalf("pulse %d, %v; want %d, %v", got, err, tc.want, tc.err)
			}
			if climbed := len(f.links) > 0; climbed != (tc.climbTo > 0) || f.need != tc.climbTo {
				t.Fatalf("climbed %v to %d; want %d", climbed, f.need, tc.climbTo)
			}
		})
	}
}

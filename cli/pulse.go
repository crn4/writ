package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/ledger"
)

const (
	pulseLag       = 20
	notAfterMargin = 30
	maxPulseAnswer = 1 << 18
	pulseRetry     = 300 * time.Millisecond
)

var ErrNoPulse = errors.New("no pulse signed by more than 2/3 of the anchor set from more than a third of the anchors")

var errNoAnswer = fmt.Errorf("%w: the anchors are down, stuck, or not reachable", ErrNoPulse)

func askPulse(ctx context.Context, client *http.Client, url string) (fresh.Answer, fresh.Nonce, error) {
	var nonce fresh.Nonce
	if _, err := rand.Read(nonce[:]); err != nil {
		return fresh.Answer{}, nonce, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url+"/fresh", bytes.NewReader(fresh.AppendPulseRequest(nil, &nonce)))
	if err != nil {
		return fresh.Answer{}, nonce, err
	}
	req.Header.Set("Content-Type", "application/cbor")
	res, err := client.Do(req)
	if err != nil {
		return fresh.Answer{}, nonce, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fresh.Answer{}, nonce, errors.New(res.Status)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, maxPulseAnswer))
	if err != nil {
		return fresh.Answer{}, nonce, err
	}
	a, err := fresh.DecodeAnswer(b)
	return a, nonce, err
}

func (e *Env) pulseNow(l *ledger.Ledger, c *chainConfig) (uint64, error) {
	pinned, err := anchortls.Pinned(c.AnchorKeys)
	if err != nil {
		return 0, err
	}
	keys, err := anchortls.Anchors(l.State())
	if err != nil {
		return 0, err
	}
	if urls := rosterURLs(l.State(), c.RPC); !covered(len(urls), len(keys)) {
		return 0, fmt.Errorf("%w: rpc in chain.json and the state's addresses give %d of the %d anchors; list the anchors without an address in the state in rpc", ErrNoPulse, len(urls), len(keys))
	}
	ask := time.Duration(c.AnchorTimeoutMS) * time.Millisecond
	deadline := time.Now().Add(time.Duration(c.TimeoutSeconds) * time.Second)
	for {
		now, err := e.pulseOnce(l, c, pinned, ask)
		if !errors.Is(err, ErrNoPulse) || time.Now().After(deadline) {
			return now, err
		}
		time.Sleep(pulseRetry)
	}
}

func refuseRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

type heard struct {
	a     fresh.Answer
	nonce fresh.Nonce
	ok    bool
}

func covered(n, set int) bool { return 3*n > set }

func gather(l *ledger.Ledger, client *http.Client, urls []string, keys []fresh.Anchor, timeout time.Duration) ([]fresh.Answer, []fresh.Answer) {
	ctx, cancel := context.WithCancel(context.Background())
	answers := make(chan heard, len(urls))
	var wg sync.WaitGroup
	for _, u := range urls {
		wg.Add(1)
		go func() {
			defer wg.Done()
			actx, acancel := context.WithTimeout(ctx, timeout)
			defer acancel()
			a, nonce, err := askPulse(actx, client, u)
			answers <- heard{a: a, nonce: nonce, ok: err == nil}
		}()
	}
	chainID := []byte(l.State().ChainID())
	var got, ahead []fresh.Answer
	same := func(a *fresh.Answer) func(fresh.Answer) bool {
		return func(x fresh.Answer) bool { return x.Anchor == a.Anchor }
	}
	for range urls {
		h := <-answers
		a := &h.a
		if !h.ok || slices.ContainsFunc(got, same(a)) || slices.ContainsFunc(ahead, same(a)) {
			continue
		}
		j := slices.IndexFunc(keys, func(k fresh.Anchor) bool { return k.ID == a.Anchor })
		if j < 0 || !fresh.VerifyAnswer(chainID, &h.nonce, a, &keys[j].Key) {
			continue
		}
		t, ok := pulseTime(l, &a.Pulse)
		if !ok && a.Pulse.Height > l.Height() {
			ahead = append(ahead, *a)
			continue
		}
		if !ok || t+pulseLag < a.Clock {
			continue
		}
		if got = append(got, *a); covered(len(got), len(keys)) {
			break
		}
	}
	cancel()
	wg.Wait()
	return got, ahead
}

func pulseTime(l *ledger.Ledger, p *fresh.Pulse) (uint64, bool) {
	if p.Height < 1 {
		return 0, false
	}
	set, ok := l.AnchorsAfter(p.Height - 1)
	if !ok {
		return 0, false
	}
	signers, ok := anchortls.Signers(l.State(), set)
	if !ok {
		return 0, false
	}
	return fresh.PulseTime([]byte(l.State().ChainID()), p, signers)
}

func (e *Env) pulseOnce(l *ledger.Ledger, c *chainConfig, pinned []fresh.Anchor, timeout time.Duration) (uint64, error) {
	keys, err := anchortls.Anchors(l.State())
	if err != nil {
		return 0, err
	}
	known := anchortls.With(keys, pinned)
	tc := anchortls.Client([]byte(l.State().ChainID()), func() ([]fresh.Anchor, error) { return known, nil }, time.Now)
	tr := &http.Transport{TLSClientConfig: tc, MaxIdleConnsPerHost: 1}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, CheckRedirect: refuseRedirect}
	var synced error
	got, ahead := gather(l, client, rosterURLs(l.State(), c.RPC), keys, timeout)
	var top uint64
	for i := range got {
		top = max(top, got[i].Pulse.Height)
	}
	switch {
	case covered(len(got), len(keys)):
		if top > l.Height() {
			if _, err := e.sync(l, top); err != nil {
				return 0, err
			}
		}
	case len(ahead) > 0 && covered(len(got)+len(ahead), len(keys)):
		low := ahead[0].Pulse.Height
		for i := range ahead {
			low = min(low, ahead[i].Pulse.Height)
		}
		top = max(top, low)
		_, synced = e.sync(l, top)
		got = append(got, ahead...)
	default:
		return 0, errNoAnswer
	}
	keys, err = anchortls.Anchors(l.State())
	if err != nil {
		return 0, err
	}
	var now uint64
	var n int
	for i := range got {
		a := &got[i]
		if a.Pulse.Height > l.Height() || !slices.ContainsFunc(keys, func(k fresh.Anchor) bool { return k.ID == a.Anchor }) {
			continue
		}
		t, ok := pulseTime(l, &a.Pulse)
		if !ok || t+pulseLag < a.Clock {
			continue
		}
		now, n = max(now, t), n+1
	}
	if !covered(n, len(keys)) || now == 0 {
		if synced != nil {
			return 0, fmt.Errorf("%w; climbing to the pulse: %w", errNoAnswer, synced)
		}
		return 0, errNoAnswer
	}
	return now, nil
}

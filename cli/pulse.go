package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"slices"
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

var ErrNoPulse = errors.New("no anchor answered with a pulse signed by more than 2/3 of its set: the anchors are down, stuck, or not reachable")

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
	tc, err := e.anchorTLS(l, c)
	if err != nil {
		return 0, err
	}
	tr := &http.Transport{TLSClientConfig: tc, MaxIdleConnsPerHost: 1}
	defer tr.CloseIdleConnections()
	client := &http.Client{Timeout: time.Duration(c.TimeoutSeconds) * time.Second, Transport: tr}
	deadline := time.Now().Add(time.Duration(c.TimeoutSeconds) * time.Second)
	for {
		now, err := e.pulseOnce(l, c, client)
		if !errors.Is(err, ErrNoPulse) || time.Now().After(deadline) {
			return now, err
		}
		time.Sleep(pulseRetry)
	}
}

func (e *Env) pulseOnce(l *ledger.Ledger, c *chainConfig, client *http.Client) (uint64, error) {
	keys, err := anchortls.Anchors(l.State())
	if err != nil {
		return 0, err
	}
	var got []fresh.Answer
	var top uint64
	for _, u := range c.RPC {
		a, nonce, err := askPulse(context.Background(), client, u)
		if err != nil {
			continue
		}
		j := slices.IndexFunc(keys, func(k fresh.Anchor) bool { return k.ID == a.Anchor })
		if j < 0 || !fresh.VerifyAnswer([]byte(l.State().ChainID()), &nonce, &a, &keys[j].Key) {
			continue
		}
		got, top = append(got, a), max(top, a.Pulse.Height)
	}
	if len(got) == 0 {
		return 0, ErrNoPulse
	}
	if top > l.Height() {
		if _, err := e.sync(l, top); err != nil {
			return 0, err
		}
	}
	keys, err = anchortls.Anchors(l.State())
	if err != nil {
		return 0, err
	}
	var now uint64
	for i := range got {
		a := &got[i]
		if a.Pulse.Height > l.Height() || !slices.ContainsFunc(keys, func(k fresh.Anchor) bool { return k.ID == a.Anchor }) {
			continue
		}
		if a.Pulse.Height < 1 {
			continue
		}
		set, ok := l.AnchorsAfter(a.Pulse.Height - 1)
		if !ok {
			continue
		}
		signers, ok := anchortls.Signers(l.State(), set)
		if !ok {
			continue
		}
		t, ok := fresh.PulseTime([]byte(l.State().ChainID()), &a.Pulse, signers)
		if !ok || t+pulseLag < a.Clock {
			continue
		}
		now = max(now, t)
	}
	if now == 0 {
		return 0, ErrNoPulse
	}
	return now, nil
}

package mobile

import (
	"context"
	"crypto/rand"
	"errors"
	"time"

	"github.com/crn4/writ/relay"
)

var errNoGateway = errors.New("mobile: no gateway peer to register for")

func (c *Core) poke() {
	select {
	case c.kick <- struct{}{}:
	default:
	}
}

func (c *Core) relays(ctx context.Context) {
	defer close(c.looped)
	t := time.NewTimer(time.Hour)
	t.Stop()
	defer t.Stop()
	var b relayBackoff
	for {
		kicked := false
		select {
		case <-ctx.Done():
			return
		case <-c.kick:
			kicked = true
		case <-t.C:
		}
		if len(c.ends.relayed()) == 0 {
			c.registered.Store(false)
			b.wait = 0
			t.Stop()
			continue
		}
		if err := c.register(ctx); err != nil {
			c.registered.Store(false)
			if ctx.Err() != nil {
				return
			}
			if errors.Is(err, errNoGateway) {
				b.wait = 0
				t.Stop()
				continue
			}
			c.log.Warn("relay registration", "relay", c.relay().String(), "err", err)
			delay, next := b.fail(c.set.RelaySwitch, len(c.relayAddrs()), time.Duration(c.set.RoundRetry), time.Duration(c.set.RelayEvery))
			if next {
				c.nextRelay()
				c.log.Info("trying the next relay", "relay", c.relay().String())
			}
			t.Reset(delay)
			continue
		}
		b.ok()
		renewed := kicked || !c.registered.Load()
		c.registered.Store(true)
		if renewed {
			c.handshake()
		}
		t.Reset(time.Duration(c.set.RelayEvery))
	}
}

func (c *Core) handshake() {
	c.applied.Lock()
	defer c.applied.Unlock()
	gws := c.ends.relayed()
	for i := range gws {
		if err := c.tun.SetEndpoint(&gws[i].wg, gws[i].target); err != nil {
			c.log.Warn("a gateway through the relay", "err", err)
		}
	}
}

func (c *Core) register(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, time.Duration(c.set.RelayWait))
	defer cancel()
	chainID := c.net.ChainID()
	return c.bind.Register(ctx, c.relay(), func(n relay.Nonce) ([]byte, error) {
		if len(c.ends.relayed()) == 0 {
			return nil, errNoGateway
		}
		r := relay.Register{Node: c.node, Nonce: n}
		if err := r.Sign(c.signer, chainID, rand.Reader); err != nil {
			return nil, err
		}
		return r.Append(nil), nil
	})
}

type relayBackoff struct {
	failed int
	wait   time.Duration
}

func (b *relayBackoff) fail(switchAt, relays int, retry, most time.Duration) (time.Duration, bool) {
	b.failed++
	if b.failed >= switchAt && relays > 1 {
		b.failed = 0
		return 0, true
	}
	b.wait = min(max(2*b.wait, retry), most)
	return b.wait, false
}

func (b *relayBackoff) ok() { b.failed, b.wait = 0, 0 }

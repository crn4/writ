package run

import (
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"
)

func TestAMemberHoldEndsByTheWallClock(t *testing.T) {
	notAfter := time.Unix(2_000_000_000, 0)
	var now atomic.Int64
	now.Store(notAfter.Add(-time.Hour).Unix())
	m := &Member{plane: plane{log: slog.New(slog.DiscardHandler)}, notAfter: notAfter, tick: 5 * time.Millisecond,
		wall: func() time.Time { return time.Unix(now.Load(), 0) }}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- m.hold(ctx) }()
	for _, at := range []time.Time{notAfter.Add(-time.Second), notAfter.Add(-2 * time.Hour)} {
		now.Store(at.Unix())
		select {
		case err := <-done:
			t.Fatalf("the hold ended %v before NotAfter: %v", notAfter.Sub(at), err)
		case <-time.After(100 * time.Millisecond):
		}
	}
	now.Store(notAfter.Unix())
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("the hold at NotAfter: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the hold outlives NotAfter on the wall clock")
	}
	now.Store(notAfter.Add(-time.Hour).Unix())
	stopped, stop := context.WithCancel(context.Background())
	go func() { done <- m.hold(stopped) }()
	stop()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("a stopped hold: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a stopped hold keeps running")
	}
}

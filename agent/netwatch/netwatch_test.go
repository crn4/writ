package netwatch

import (
	"context"
	"os"
	"testing"
	"time"
)

func TestWatchStops(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	_, done, err := open(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the reader did not stop with its context")
	}
}

func TestWatchSignalsOnce(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch, _ := watch(ctx, r, func(b []byte) bool { return b[0] == 'y' })
	for _, m := range []string{"n", "y", "y", "y"} {
		w.Write([]byte(m))
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatal("no signal")
	}
	select {
	case <-ch:
		t.Fatal("signals not coalesced")
	case <-time.After(50 * time.Millisecond):
	}
	w.Write([]byte("n"))
	select {
	case <-ch:
		t.Fatal("an irrelevant message signalled")
	case <-time.After(50 * time.Millisecond):
	}
}

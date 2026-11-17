package mobile

import (
	"testing"
	"time"
)

func TestWaitChange(t *testing.T) {
	c := &Core{changed: newChange()}
	start := time.Now()
	if g := c.WaitChange(0, 30*time.Millisecond); g != 0 {
		t.Fatalf("generation %d without a notification", g)
	}
	if d := time.Since(start); d < 30*time.Millisecond {
		t.Fatalf("returned after %v", d)
	}
	got := make(chan uint64, 2)
	for range 2 {
		go func() { got <- c.WaitChange(0, 10*time.Second) }()
	}
	time.Sleep(50 * time.Millisecond)
	c.changed.notify()
	for range 2 {
		select {
		case g := <-got:
			if g != 1 {
				t.Fatalf("a waiter got generation %d", g)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("a waiter not woken")
		}
	}
	c.changed.notify()
	start = time.Now()
	if g := c.WaitChange(1, 10*time.Second); g != 2 || time.Since(start) > slow*time.Second {
		t.Fatalf("a change before the wait was missed: %d after %v", g, time.Since(start))
	}
	if g := c.WaitChange(2, 20*time.Millisecond); g != 2 {
		t.Fatalf("generation %d after a timeout", g)
	}
}

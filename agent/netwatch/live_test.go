//go:build live && (linux || darwin)

package netwatch

import (
	"context"
	"os/exec"
	"testing"
	"time"
)

func TestLiveWatchSeesAnAddress(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch, err := Watch(ctx)
	if err != nil {
		t.Fatal(err)
	}
	add, del := liveAddress()
	t.Cleanup(func() { exec.Command(del[0], del[1:]...).Run() })
	if out, err := exec.Command(add[0], add[1:]...).CombinedOutput(); err != nil {
		t.Fatalf("%v: %v\n%s", add, err, out)
	}
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal("no event for a new address")
	}
}

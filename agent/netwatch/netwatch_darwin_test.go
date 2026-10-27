package netwatch

import (
	"testing"

	"golang.org/x/sys/unix"
)

func TestRouteChange(t *testing.T) {
	for typ, want := range map[byte]bool{unix.RTM_NEWADDR: true, unix.RTM_DELADDR: true, unix.RTM_IFINFO: true, unix.RTM_ADD: false, unix.RTM_GET: false} {
		if got := routeChange([]byte{0, 0, 5, typ}); got != want {
			t.Fatalf("type %d: %v", typ, got)
		}
	}
	if routeChange([]byte{0, 0, 5}) {
		t.Fatal("a short message counted")
	}
}

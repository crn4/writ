package fold

import (
	"testing"

	"github.com/crn4/writ/access"
	"github.com/crn4/writ/nodes"
)

func TestNodesRebuildTakesParsedKeys(t *testing.T) {
	n, _ := accessNetwork(t, 64)
	tb := access.NewBuilder().Build(n.s, n.now)
	old := nodes.Build(n.s, tb, nil)
	fresh := testing.AllocsPerRun(5, func() { nodes.Build(n.s, tb, nil) })
	reused := testing.AllocsPerRun(5, func() { nodes.Build(n.s, tb, old) })
	if fresh < 64 || reused > fresh/4 {
		t.Fatalf("a rebuild over the last directory allocates %.0f times, a fresh build %.0f", reused, fresh)
	}
}

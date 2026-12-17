package anchor

import (
	"testing"

	"github.com/crn4/writ/internal/opgen"
	"github.com/crn4/writ/params"
)

func TestLargestOperationsFitTheMempool(t *testing.T) {
	for _, c := range opgen.Largest(params.Default().Limits) {
		if c.Name == "grant" {
			if len(c.Envelope) <= maxTxBytes {
				t.Errorf("the largest grant, %d bytes, now fits the mempool: check it like the others", len(c.Envelope))
			}
			continue
		}
		if len(c.Envelope) > maxTxBytes {
			t.Errorf("the largest %s is %d bytes, over the mempool's %d", c.Name, len(c.Envelope), maxTxBytes)
		}
	}
}

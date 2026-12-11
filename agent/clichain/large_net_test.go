package clichain_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/crn4/writ/anchor/anchortest"
)

func TestLargeOperationOnChain(t *testing.T) {
	if testing.Short() {
		t.Skip("runs CometBFT nodes")
	}
	o := newOperator(t, "root-key", "a")
	c := anchortest.NewRooted(t, anchorBin, 1, o.rootKey())
	c.WaitHeight(0, 2)
	o.run("chain init -genesis " + genesisFile(c.TN.Home(0)) + " -rpc " + urls(&c.TN, 0))
	paths := make([]string, 200)
	for i := range paths {
		paths[i] = fmt.Sprintf("t1/%s%03d/*", strings.Repeat("p", 40), i)
	}
	area := strings.Join(paths, "|")
	o.op("grant -as root -subject a -label a -caps grant:"+area+",enroll:"+area+",rule:"+area+",route:"+area+" -limit 2 -term 6d", "root-key", "a")
	o.submit("root:1")
}

//go:build standunchecked

package anchor

import (
	"fmt"
	"os"
)

const uncheckedTxs = true

func init() {
	if os.Getenv("WRIT_STAND_UNCHECKED") != "1" {
		fmt.Fprintln(os.Stderr, "writ-anchor: a stand build that takes operations without checking them; it runs only with WRIT_STAND_UNCHECKED=1")
		os.Exit(2)
	}
}

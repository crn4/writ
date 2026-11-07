package clichain

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/crn4/writ/agent/follow"
	"github.com/crn4/writ/cli"
	"github.com/crn4/writ/ledger"
)

func TestClassify(t *testing.T) {
	for _, c := range []struct {
		err         error
		unreachable bool
		hint        bool
	}{
		{errors.New("connection refused"), true, false},
		{follow.ErrBlock, true, false},
		{follow.ErrSource, true, false},
		{fmt.Errorf("%w: %w", follow.ErrDiverged, follow.ErrWithheld), false, false},
		{ledger.ErrBroken, false, false},
		{follow.ErrConflict, false, false},
		{follow.ErrRoot, false, false},
		{fmt.Errorf("%w: %w", follow.ErrPending, follow.ErrWithheld), true, false},
		{follow.ErrNoHeads, true, false},
		{follow.ErrOld, false, true},
		{follow.ErrExpired, false, true},
	} {
		err := classify(c.err)
		if !errors.Is(err, c.err) || errors.Is(err, cli.ErrUnreachable) != c.unreachable || strings.Contains(err.Error(), "writ chain trust") != c.hint {
			t.Fatalf("%v: %v", c.err, err)
		}
	}
}

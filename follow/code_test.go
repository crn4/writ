package follow

import (
	"errors"
	"fmt"
	"testing"

	"github.com/crn4/writ/fresh"
)

func TestCode(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{nil, ""},
		{ErrExpired, "expired"},
		{fmt.Errorf("start: %w", ErrOld), "expired"},
		{errors.Join(errors.New("round"), fresh.ErrTrust), "expired"},
		{ErrRoot, "root"},
		{ErrConflict, "conflict"},
		{fmt.Errorf("apply: %w", ErrDiverged), "diverged"},
		{errors.Join(ErrBusy, errors.New("429")), "busy"},
		{fmt.Errorf("%w: %w", ErrUpgrade, errors.New("fold")), "update"},
		{ErrSource, "failed"},
		{errors.New("follow: the trusted header is older than the trusting period"), "failed"},
	} {
		if got := Code(c.err); got != c.want {
			t.Errorf("%v: %q, want %q", c.err, got, c.want)
		}
	}
}

func TestUpgradeIsFatal(t *testing.T) {
	if !Fatal(fmt.Errorf("apply: %w", ErrUpgrade)) {
		t.Fatal("unknown rules do not stop the follower")
	}
}

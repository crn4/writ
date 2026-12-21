package follow

import (
	"errors"
	"fmt"
	"io/fs"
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

func TestHolds(t *testing.T) {
	for _, c := range []struct {
		err  error
		hold bool
	}{
		{nil, false},
		{ErrUpgrade, true},
		{fmt.Errorf("apply: %w", ErrUpgrade), true},
		{fmt.Errorf("%w: %w", ErrPending, ErrUpgrade), true},
		{ErrStranded, false},
		{errors.Join(ErrStranded, ErrUpgrade), false},
		{errors.Join(ErrUpgrade, ErrStranded), false},
		{ErrExpired, false},
		{errors.Join(ErrUpgrade, ErrExpired), false},
		{ErrRoot, false},
		{errors.Join(ErrUpgrade, ErrRoot), false},
		{ErrDiverged, false},
		{ErrConflict, false},
		{errors.New(ErrUpgrade.Error()), false},
	} {
		if got := Holds(c.err); got != c.hold {
			t.Errorf("%v: holds %v, want %v", c.err, got, c.hold)
		}
	}
}

func TestWithUpgrade(t *testing.T) {
	for _, tc := range []struct {
		name          string
		code, msg     string
		upgrade       bool
		wantCode, err string
	}{
		{"no update", "", "", false, "", ""},
		{"no update beside a failure", "failed", "down", false, "failed", "down"},
		{"no error", "", "", true, "update", ErrUpgrade.Error()},
		{"a failed round", "failed", "round", true, "update", "round"},
		{"a busy anchor", "busy", "429", true, "update", "429"},
		{"expired", "expired", "old", true, "expired", "old"},
		{"root", "root", "other", true, "root", "other"},
		{"conflict", "conflict", "two", true, "conflict", "two"},
		{"diverged", "diverged", "state", true, "diverged", "state"},
	} {
		code, msg := WithUpgrade(tc.code, tc.msg, tc.upgrade)
		if code != tc.wantCode || msg != tc.err {
			t.Errorf("%s: code %q, error %q", tc.name, code, msg)
		}
	}
}

func TestSourceFault(t *testing.T) {
	for _, c := range []struct {
		name  string
		err   error
		fault bool
	}{
		{"a snapshot that does not check", errors.Join(errCheck, ErrSnapshotHead), true},
		{"blocks that do not verify", fmt.Errorf("%w: %w", ErrPending, ErrSource), true},
		{"an answer that does not decode", ErrAnswer, true},
		{"an answer too long", ErrTooLong, true},
		{"a slow anchor", errors.Join(ErrSlow, errDown), true},
		{"another block at the trusted height", fmt.Errorf("%w: %w: %v", ErrPending, ErrAnotherRoot, ErrRoot), true},
		{"behind the trusted block", ErrPending, false},
		{"behind the trusted block, then down", fmt.Errorf("%w: %w", ErrPending, errDown), false},
		{"a block ahead of the clock", fmt.Errorf("%w: %w", ErrPending, ErrAhead), false},
		{"a block ahead of the clock alone", ErrAhead, false},
		{"down", errDown, false},
		{"no snapshot", ErrNoSnapshot, false},
		{"the ledger not written", errors.Join(ErrInstall, errors.New("no space left on device")), false},
		{"a directory that cannot be made", &fs.PathError{Op: "mkdir", Path: "/locked/home", Err: fs.ErrPermission}, false},
	} {
		if got := SourceFault(c.err); got != c.fault {
			t.Errorf("%s: %v, want %v", c.name, got, c.fault)
		}
	}
}

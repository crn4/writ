//go:build linux || darwin

package main

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

func TestStoppedOnlyWhenTheContextIs(t *testing.T) {
	live := context.Background()
	done, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tc := range []struct {
		name string
		ctx  context.Context
		err  error
		want bool
	}{
		{"stopped", done, context.Canceled, true},
		{"stopped, wrapped", done, fmt.Errorf("open: %w", context.Canceled), true},
		{"cancelled while running", live, context.Canceled, false},
		{"another error after the stop", done, errors.New("ledger"), false},
		{"no error", live, nil, false},
	} {
		if got := stopped(tc.ctx, tc.err); got != tc.want {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
}

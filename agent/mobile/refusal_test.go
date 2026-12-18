package mobile

import (
	"testing"
	"time"

	"github.com/crn4/writ/bundle"
)

func TestPhoneRefusalTerm(t *testing.T) {
	s := (&Core{net: &bundle.Network{}}).snapshot()
	for fails, want := range map[int]time.Duration{0: 5 * time.Minute, 1: 10 * time.Minute, 5: 160 * time.Minute, 6: 4 * time.Hour, 60: 4 * time.Hour} {
		if got := s.Term(fails); got != want {
			t.Errorf("after %d failed attempts the phone's refusal term is %v, want %v", fails, got, want)
		}
	}
}

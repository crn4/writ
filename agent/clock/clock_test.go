package clock

import (
	"testing"
	"time"
)

func TestParseBoot(t *testing.T) {
	for _, c := range []struct {
		in string
		ok bool
	}{
		{"0f6b3a5e-8c1d-4e2f-9a7b-1c2d3e4f5a6b\n", true},
		{"0F6B3A5E-8C1D-4E2F-9A7B-1C2D3E4F5A6B", true},
		{"0f6b3a5e8c1d4e2f9a7b1c2d3e4f5a6b", true},
		{"0f6b3a5e-8c1d-4e2f-9a7b-1c2d3e4f5a6", false},
		{"zf6b3a5e-8c1d-4e2f-9a7b-1c2d3e4f5a6b", false},
		{"00000000-0000-0000-0000-000000000000", false},
		{"", false},
	} {
		if _, err := parseBoot(c.in); (err == nil) != c.ok {
			t.Errorf("%q: %v", c.in, err)
		}
	}
}

func TestClockAndBoot(t *testing.T) {
	a, err := Seconds()
	if err != nil {
		t.Fatal(err)
	}
	b1, err := Boot()
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond)
	b, err := Seconds()
	if err != nil || b < a+1 || b > a+3 {
		t.Fatalf("clock went from %d to %d: %v", a, b, err)
	}
	if b2, err := Boot(); err != nil || b2 != b1 {
		t.Fatalf("boot id changed within one boot: %v", err)
	}
}

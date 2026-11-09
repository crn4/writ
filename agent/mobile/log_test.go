package mobile

import (
	"slices"
	"testing"
)

func TestRingCollapsesRepeats(t *testing.T) {
	write := func(r *ring, lines ...string) {
		for _, l := range lines {
			r.Write([]byte(l + "\n"))
		}
	}
	r := newRing(3)
	write(r, `time=T1 level=WARN msg="a"`, `time=T2 level=WARN msg="a"`, `time=T3 level=WARN msg="a"`, `time=T4 level=INFO msg="b"`, "no time", "no time")
	if got, want := r.snapshot(), []string{`time=T1 level=WARN msg="a" repeated=3 until=T3`, `time=T4 level=INFO msg="b"`, "no time repeated=2"}; !slices.Equal(got, want) {
		t.Fatalf("%q", got)
	}
	r = newRing(8)
	write(r, `time=T1 msg="send"`, `time=T2 msg="handshake"`, `time=T3 msg="send"`, `time=T4 msg="handshake"`, `time=T5 msg="send"`)
	if got, want := r.snapshot(), []string{`time=T1 msg="send" repeated=3 until=T5`, `time=T2 msg="handshake" repeated=2 until=T4`}; !slices.Equal(got, want) {
		t.Fatalf("interleaved: %q", got)
	}
	write(r, "1", "2", "3", "4", `time=T6 msg="send"`)
	if got := r.snapshot(); len(got) != 7 || got[6] != `time=T6 msg="send"` {
		t.Fatalf("a line past the lookback: %q", got)
	}
	r = newRing(8)
	write(r, "a", "1", "2", "3", "a")
	if got := r.snapshot(); !slices.Equal(got, []string{"a repeated=2", "1", "2", "3"}) {
		t.Fatalf("four back in a ring of eight: %q", got)
	}
	write(r, "4", "5", "6", "7", "a")
	if got := r.snapshot(); !slices.Equal(got, []string{"1", "2", "3", "4", "5", "6", "7", "a"}) {
		t.Fatalf("five back in a ring of eight: %q", got)
	}
	r = newRing(2)
	write(r, "a", "b", "a", "c")
	if got := r.snapshot(); !slices.Equal(got, []string{"a", "c"}) {
		t.Fatalf("a line from the slot about to go: %q", got)
	}
	r = newRing(2)
	write(r, "x", "y", "z")
	if got := r.snapshot(); !slices.Equal(got, []string{"y", "z"}) {
		t.Fatalf("wrap: %q", got)
	}
	r = newRing(1)
	write(r, `time=T1 msg="a"`, `time=T2 msg="a"`, "b")
	if got := r.snapshot(); !slices.Equal(got, []string{"b"}) {
		t.Fatalf("one line: %q", got)
	}
}

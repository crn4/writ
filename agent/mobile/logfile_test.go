package mobile

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestLogSurvivesARestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), LogFile)
	r := openRing(8, path)
	r.Write([]byte("time=1 msg=one\n"))
	r.Write([]byte("time=2 msg=two\n"))
	r.Write([]byte("time=3 msg=two\n"))
	r.close()
	again := openRing(8, path)
	defer again.close()
	got := again.snapshot()
	want := []string{runStart, "time=1 msg=one", "time=2 msg=two", runStart}
	if !slices.Equal(got, want) {
		t.Fatalf("after a restart: %q, want %q", got, want)
	}
}

func TestLogFileIsCapped(t *testing.T) {
	path := filepath.Join(t.TempDir(), LogFile)
	r := openRing(4, path)
	line := strings.Repeat("x", 400)
	for i := range 1000 {
		r.Write(fmt.Appendf(nil, "%d %s", i, line))
	}
	r.close()
	for _, p := range []string{path, path + ".1"} {
		st, err := os.Stat(p)
		if err != nil || st.Size() > maxLog {
			t.Fatalf("%s: %v %v", p, st, err)
		}
	}
	again := openRing(4, path)
	defer again.close()
	got := again.snapshot()
	if len(got) != 4 || !strings.HasPrefix(got[2], "999 ") || got[3] != runStart {
		t.Fatalf("tail after rotation: %q", got)
	}
}

func thisRun(log []string) []string {
	for i := len(log) - 1; i >= 0; i-- {
		if log[i] == runStart {
			return log[i+1:]
		}
	}
	return log
}

func TestRepeatsStopAtAStart(t *testing.T) {
	path := filepath.Join(t.TempDir(), LogFile)
	r := openRing(8, path)
	r.Write([]byte("time=1 msg=up\n"))
	r.close()
	again := openRing(8, path)
	defer again.close()
	again.Write([]byte("time=2 msg=up\n"))
	got := again.snapshot()
	want := []string{runStart, "time=1 msg=up", runStart, "time=2 msg=up"}
	if !slices.Equal(got, want) {
		t.Fatalf("a repeat across a start: %q, want %q", got, want)
	}
}

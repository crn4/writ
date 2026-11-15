package anchor

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cometbft/cometbft/libs/log"
)

type lines struct{ got *[]string }

func (l lines) Debug(msg string, _ ...any) { *l.got = append(*l.got, "debug") }
func (l lines) Info(msg string, _ ...any)  { *l.got = append(*l.got, "info") }
func (l lines) Error(msg string, _ ...any) { *l.got = append(*l.got, "error") }
func (l lines) With(...any) log.Logger     { return l }

func TestLogLevel(t *testing.T) {
	cases := []struct {
		level LogLevel
		valid bool
		want  []string
	}{
		{LogDebug, true, []string{"debug", "info", "error"}},
		{LogInfo, true, []string{"info", "error"}},
		{LogError, true, []string{"error"}},
		{LogNone, true, nil},
		{"", false, nil},
		{"warn", false, nil},
		{"INFO", false, nil},
		{"info ", false, nil},
	}
	for _, c := range cases {
		t.Run(string(c.level), func(t *testing.T) {
			cfg := DefaultNodeConfig(t.TempDir())
			cfg.LogLevel = c.level
			if err := cfg.Validate(); (err == nil) != c.valid {
				t.Fatalf("validate %q: %v", c.level, err)
			}
			if !c.valid {
				return
			}
			var got []string
			l := cfg.logger(lines{&got}).With("module", "consensus")
			l.Debug("d")
			l.Info("i")
			l.Error("e")
			if !slices.Equal(got, c.want) {
				t.Fatalf("level %s passed %v, want %v", c.level, got, c.want)
			}
		})
	}
}

func TestLogLevelDefaultAndFile(t *testing.T) {
	home := t.TempDir()
	cfg := DefaultNodeConfig(home)
	if cfg.LogLevel != LogInfo {
		t.Fatalf("default level %q", cfg.LogLevel)
	}
	if err := SaveNodeConfig(home, &cfg); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(home, NodeFile))
	if err != nil || !strings.Contains(string(b), `"log_level": "info"`) {
		t.Fatalf("node.json does not show the level: %v", err)
	}
	for _, c := range []struct {
		from, to string
		want     LogLevel
		ok       bool
	}{
		{`"log_level": "info"`, `"log_level": "error"`, LogError, true},
		{`"log_level": "info",`, ``, LogInfo, true},
		{`"log_level": "info"`, `"log_level": "verbose"`, "", false},
		{`"log_level": "info"`, `"log_level": 1`, "", false},
	} {
		edited := strings.Replace(string(b), c.from, c.to, 1)
		if edited == string(b) {
			t.Fatalf("%s not in node.json", c.from)
		}
		if err := os.WriteFile(filepath.Join(home, NodeFile), []byte(edited), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := LoadNodeConfig(home)
		if (err == nil) != c.ok || c.ok && got.LogLevel != c.want {
			t.Fatalf("%s: %q %v", c.to, got.LogLevel, err)
		}
	}
}

func TestClockWatchLogsTransitions(t *testing.T) {
	cases := []struct {
		name  string
		reads []bool
		want  []string
	}{
		{"synchronized throughout", []bool{true, true, true}, nil},
		{"lost and regained", []bool{true, true, false, false, true, true}, []string{"error", "info"}},
		{"unsynchronized at start", []bool{false, false, true}, []string{"error", "info"}},
		{"flapping", []bool{true, false, true, false}, []string{"error", "info", "error"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var got []string
			i := 0
			w := clockWatch(func() (bool, error) { ok := c.reads[i]; i++; return ok, nil }, lines{&got})
			for range c.reads {
				w()
			}
			if !slices.Equal(got, c.want) {
				t.Fatalf("logged %v, want %v", got, c.want)
			}
		})
	}
}

func TestClockWatchReadErrorKeepsTheState(t *testing.T) {
	var got []string
	reads := []struct {
		ok  bool
		err error
	}{{true, nil}, {false, os.ErrPermission}, {false, os.ErrPermission}, {true, nil}}
	i := 0
	w := clockWatch(func() (bool, error) { r := reads[i]; i++; return r.ok, r.err }, lines{&got})
	for range reads {
		w()
	}
	if !slices.Equal(got, []string{"error"}) {
		t.Fatalf("logged %v", got)
	}
}

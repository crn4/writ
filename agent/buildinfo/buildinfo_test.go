package buildinfo

import (
	"runtime/debug"
	"testing"
)

func TestRevision(t *testing.T) {
	for _, c := range []struct {
		name     string
		settings []debug.BuildSetting
		want     string
	}{
		{"no vcs", nil, "(devel)"},
		{"clean", []debug.BuildSetting{{Key: "vcs.revision", Value: "4ef6b9b0123456789abcdef"}, {Key: "vcs.modified", Value: "false"}}, "4ef6b9b01234"},
		{"dirty", []debug.BuildSetting{{Key: "vcs.modified", Value: "true"}, {Key: "vcs.revision", Value: "4ef6b9b0123456789abcdef"}}, "4ef6b9b01234+dirty"},
		{"short", []debug.BuildSetting{{Key: "vcs.revision", Value: "abc"}}, "abc"},
	} {
		info := &debug.BuildInfo{Main: debug.Module{Version: "(devel)"}, Settings: c.settings}
		if got := revision(info); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

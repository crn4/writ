package statusd

import (
	"testing"
	"time"
)

func TestJudge(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	for _, c := range []struct {
		name      string
		handshake int64
		want      string
	}{
		{"never", 0, Never},
		{"just now", now.Unix(), Online},
		{"in the future", now.Unix() + 30, Online},
		{"one second under the threshold", now.Unix() - 179, Online},
		{"at the threshold", now.Unix() - 180, Offline},
		{"long ago", now.Unix() - 86400, Offline},
		{"the epoch's first second", 1, Offline},
	} {
		p := []Peer{{Handshake: c.handshake}}
		Judge(p, now, 3*time.Minute)
		if p[0].State != c.want {
			t.Errorf("%s: %q, want %q", c.name, p[0].State, c.want)
		}
	}
}

func TestJudgeOrder(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	peers := []Peer{
		{Name: "never-b", IPv6: "fd00::2"},
		{Name: "old", Handshake: now.Unix() - 3600},
		{Name: "never-a", IPv6: "fd00::9"},
		{Name: "recent", Handshake: now.Unix() - 5},
		{Name: "same-b", Handshake: now.Unix() - 60},
		{Name: "same-a", Handshake: now.Unix() - 60},
		{Name: "older", Handshake: now.Unix() - 7200},
		{Name: "never-a", IPv6: "fd00::1"},
	}
	Judge(peers, now, 3*time.Minute)
	want := []string{"recent/", "same-a/", "same-b/", "old/", "older/", "never-a/fd00::1", "never-a/fd00::9", "never-b/fd00::2"}
	for i, p := range peers {
		if got := p.Name + "/" + p.IPv6; got != want[i] {
			t.Fatalf("position %d: %s, want %s (%+v)", i, got, want[i], peers)
		}
	}
}

package mobile

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/crn4/writ/agent/clock"
	"github.com/crn4/writ/genesis"
	"golang.zx2c4.com/wireguard/conn"
)

func TestStatusAnchors(t *testing.T) {
	cases := []struct {
		name string
		urls string
		log  string
	}{
		{"one anchor", "https://127.0.0.1:1",
			`asked=1 answered=0 counted=0 no_answer=1 first="https://127.0.0.1:1: dial tcp 127.0.0.1:1: connect: connection refused"`},
		{"two anchors", "https://127.0.0.1:1,https://127.0.0.1:2",
			`asked=2 answered=0 counted=0 no_answer=2 first="https://127.0.0.1:1: dial tcp 127.0.0.1:1: connect: connection refused"`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			g := testGenesis(t)
			fr, srv := seeded(t, "freshness"), seeded(t, "server")
			b := makeBundle(t, g, c.urls, []genesis.Key{genesis.KeyOf(pubOf(&fr))}, 5, [32]byte{1}, pubOf(&srv),
				netip.MustParseAddrPort("127.0.0.1:51820"), "server.infra.writ.internal")
			k, dir := newKeys(t), t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, SettingsFile), []byte(`{"memory_limit": 0, "procs": 0, "snapshot": false, "loop": {"tick": "50ms", "sweep": "1s", "step": "1s"}}`), 0o600); err != nil {
				t.Fatal(err)
			}
			addr := address(t, b, k)
			core, err := start(dir, b, k, netTUN(&addr, nil), conn.NewDefaultBind(), clock.System{})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(core.Stop)
			st := core.Status()
			want := `level=WARN msg="freshness round failed" ` + c.log
			logged := func(st Status) bool {
				return slices.ContainsFunc(st.Log, func(l string) bool { msg, _ := untimed(l); return strings.HasPrefix(msg, want) })
			}
			for deadline := time.Now().Add(10 * time.Second); (st.LastRound == 0 || !logged(st)) && time.Now().Before(deadline); st = core.Status() {
				time.Sleep(50 * time.Millisecond)
			}
			urls := strings.Split(c.urls, ",")
			if len(st.Anchors) != len(urls) {
				t.Fatalf("anchors %+v", st.Anchors)
			}
			for i, a := range st.Anchors {
				if a.URL != urls[i] || a.LastTry == 0 || a.LastOK != 0 || a.Error != "unreachable" || a.Fails != 0 {
					t.Fatalf("anchor %d: %+v", i, a)
				}
			}
			raw, err := json.Marshal(st)
			if err != nil {
				t.Fatal(err)
			}
			var back struct {
				Anchors []map[string]any `json:"anchors"`
			}
			if err := json.Unmarshal(raw, &back); err != nil || len(back.Anchors) != len(urls) {
				t.Fatalf("anchors in JSON: %s", raw)
			}
			for _, a := range back.Anchors {
				for _, key := range []string{"url", "last_try", "last_ok", "error", "fails"} {
					if _, ok := a[key]; !ok {
						t.Fatalf("no %s in %v", key, a)
					}
				}
			}
			if !logged(st) {
				t.Fatalf("no %q in the log:\n%s", want, strings.Join(st.Log, "\n"))
			}
		})
	}
}

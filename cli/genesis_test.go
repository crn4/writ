package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/state"
)

func TestChainGenesis(t *testing.T) {
	s := newShell(t, "f0", "f1", "f2", "f3")
	var specs []string
	for i := range 4 {
		p, err := s.e.public(fmt.Sprintf("f%d", i))
		if err != nil {
			t.Fatal(err)
		}
		specs = append(specs, fmt.Sprintf("%064x:%x", i+1, p.Bytes))
	}
	all := strings.Join(specs, ",")
	at := func(i int) string {
		return fmt.Sprintf("@203.0.113.%d:26668/26666/%02x%038x", i+1, i+1, i+1)
	}
	addressed := make([]string, len(specs))
	for i := range specs {
		addressed[i] = specs[i] + at(i)
	}
	allAt := strings.Join(addressed, ",")
	for _, tc := range []struct {
		name    string
		rules   string
		anchors string
		want    int
		err     error
	}{
		{name: "without anchors", want: 0},
		{name: "four anchors", anchors: all, want: 4},
		{name: "an anchor twice", anchors: all + "," + specs[0], err: state.ErrGenesis},
		{name: "a spec without a freshness key", anchors: specs[0] + "," + strings.Split(specs[1], ":")[0], err: ErrValue},
		{name: "a freshness key that is not one", anchors: fmt.Sprintf("%064x:%064x", 9, 0), err: ErrValue},
		{name: "an anchor with an address under rules 0", anchors: specs[0] + "@203.0.113.7:26662/26656/ab000000000000000000000000000000000000cd", err: ErrValue},
		{name: "four anchors with endpoints under rules 1", rules: "1", anchors: allAt, want: 4},
		{name: "an anchor without an endpoint under rules 1", rules: "1", anchors: strings.Join(append(addressed[:3:3], specs[3]), ","), err: ErrValue},
		{name: "two anchors at one IP", rules: "1", anchors: addressed[0] + "," + specs[1] + "@203.0.113.1:26668/26666/" + fmt.Sprintf("%02x%038x", 9, 9), err: state.ErrGenesis},
		{name: "an endpoint on loopback", rules: "1", anchors: specs[0] + "@127.0.0.1:26668/26666/" + fmt.Sprintf("%02x%038x", 1, 1), err: state.ErrGenesis},
		{name: "rules this release does not know", rules: fmt.Sprint(fold.Rules + 1), anchors: allAt, err: ErrValue},
		{name: "rules 1 without anchors", rules: "1", err: ErrValue},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "genesis.json")
			cmd := "chain genesis -root root-key -name home -out " + out
			if tc.anchors != "" {
				cmd += " -anchors " + tc.anchors
			}
			if tc.rules != "" {
				cmd += " -rules " + tc.rules
			}
			text, err := s.exec(cmd)
			if tc.err != nil {
				if !errors.Is(err, tc.err) {
					t.Fatalf("got %v, want %v:\n%s", err, tc.err, text)
				}
				if _, serr := os.Stat(out); serr == nil {
					t.Fatal("a refused genesis was written")
				}
				return
			}
			if err != nil {
				t.Fatalf("%v\n%s", err, text)
			}
			b, err := os.ReadFile(out)
			if err != nil {
				t.Fatal(err)
			}
			g, err := genesis.Parse(b)
			if err != nil {
				t.Fatal(err)
			}
			if len(g.Anchors) != tc.want {
				t.Fatalf("%d anchors", len(g.Anchors))
			}
			if (g.AppVersion == 1) != (tc.rules == "1") || g.AppVersion > 1 {
				t.Fatalf("app_version %d, want rules %q", g.AppVersion, tc.rules)
			}
			for i, a := range g.Anchors {
				pk, err := a.Freshness.PubKey()
				spec := fmt.Sprintf("%s:%x", a.Validator, pk.Bytes)
				if a.Endpoint != "" {
					spec += "@" + a.Endpoint
				}
				if err != nil || tc.rules == "" && spec != specs[i] || tc.rules == "1" && spec != addressed[i] {
					t.Fatalf("anchor %d %+v", i, a)
				}
			}
			if _, err := s.exec(cmd); err == nil {
				t.Fatal("an existing genesis was overwritten")
			}
		})
	}
}

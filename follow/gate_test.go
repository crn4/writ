package follow

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

var (
	iosPackages = []string{".", "github.com/crn4/writ/agent/daemon", "github.com/crn4/writ/agent/nodeplan", "github.com/crn4/writ/agent/chain", "github.com/crn4/writ/gate"}
	iosAllowed  = []string{
		"github.com/crn4/writ/",
		"filippo.io/edwards25519",
		"github.com/hdevalence/ed25519consensus",
		"github.com/oasisprotocol/curve25519-voi",
		"golang.org/x/crypto/",
		"golang.org/x/sys/",
	}
	iosBanned = []string{"cometbft", "prometheus", "goleveldb", "gogoproto"}
	binaries  = []string{"../cmd/writ-agent", "../cmd/writ", "../cmd/writ-relay"}
)

func iosTool(t *testing.T, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", args...)
	cmd.Env = append(os.Environ(), "GOOS=ios", "GOARCH=arm64", "CGO_ENABLED=0", "GOFLAGS=-p=4")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

func TestIOSBuildGate(t *testing.T) {
	if testing.Short() {
		t.Skip("runs the go tool")
	}
	deps := iosTool(t, append([]string{"list", "-deps", "-f", "{{if not .Standard}}{{.ImportPath}}{{end}}"}, iosPackages...)...)
	seen := 0
	for _, p := range strings.Fields(deps) {
		seen++
		ok := false
		for _, a := range iosAllowed {
			ok = ok || strings.HasPrefix(p, a) || p == strings.TrimSuffix(a, "/")
		}
		if !ok {
			t.Errorf("the phone core depends on %s", p)
		}
		for _, banned := range iosBanned {
			if strings.Contains(p, banned) {
				t.Errorf("the phone core depends on %s", p)
			}
		}
	}
	if seen < len(iosPackages) {
		t.Fatalf("go list named %d packages", seen)
	}
	iosTool(t, append([]string{"build", "-o", os.DevNull}, iosPackages...)...)
}

func TestBinariesWithoutComet(t *testing.T) {
	if testing.Short() {
		t.Skip("runs the go tool")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	for _, goos := range []string{"linux", "darwin"} {
		cmd := exec.CommandContext(ctx, "go", append([]string{"list", "-deps", "-f", "{{if not .Standard}}{{.ImportPath}}{{end}}"}, binaries...)...)
		cmd.Env = append(os.Environ(), "GOOS="+goos, "GOFLAGS=-p=4")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("go list: %v\n%s", err, out)
		}
		deps := strings.Fields(string(out))
		if len(deps) < len(binaries) {
			t.Fatalf("%s: go list named %d packages", goos, len(deps))
		}
		for _, p := range deps {
			for _, banned := range iosBanned {
				if strings.Contains(p, banned) {
					t.Errorf("%s: the agent, the CLI or the relay depends on %s", goos, p)
				}
			}
		}
	}
}

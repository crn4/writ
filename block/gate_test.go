package block

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

var allowedDeps = []string{
	"github.com/crn4/writ/block",
	"github.com/crn4/writ/codec",
	"github.com/oasisprotocol/curve25519-voi",
	"golang.org/x/crypto/chacha20",
	"golang.org/x/crypto/internal/alias",
}

func goTool(t *testing.T, args ...string) string {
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
	deps := goTool(t, "list", "-deps", "-f", "{{if not .Standard}}{{.ImportPath}}{{end}}", ".")
	for _, p := range strings.Fields(deps) {
		ok := false
		for _, a := range allowedDeps {
			ok = ok || p == a || strings.HasPrefix(p, a+"/")
		}
		if !ok {
			t.Errorf("the verifier depends on %s", p)
		}
		for _, banned := range []string{"cometbft", "prometheus", "goleveldb", "gogoproto"} {
			if strings.Contains(p, banned) {
				t.Errorf("the verifier depends on %s", p)
			}
		}
	}
	goTool(t, "build", "-o", os.DevNull, ".")
}

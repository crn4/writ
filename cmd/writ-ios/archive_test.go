package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOpenAClosedDescriptor(t *testing.T) {
	if d, err := openFD(1 << 20); err == nil {
		d.Close()
		t.Fatal("opened a descriptor that is not open")
	}
}

var (
	iosAllowed = []string{"github.com/crn4/writ/", "filippo.io/edwards25519", "github.com/hdevalence/ed25519consensus", "github.com/oasisprotocol/curve25519-voi",
		"golang.org/x/crypto/", "golang.org/x/sys/", "golang.org/x/net/", "golang.zx2c4.com/wireguard/"}
	iosBanned = []string{"cometbft", "prometheus", "goleveldb", "gogoproto", "/agent/run", "gvisor"}
)

func iosEnv(t *testing.T) []string {
	t.Helper()
	sdk, err1 := exec.Command("xcrun", "-sdk", "iphoneos", "--show-sdk-path").Output()
	clang, err2 := exec.Command("xcrun", "-sdk", "iphoneos", "-f", "clang").Output()
	if err1 != nil || err2 != nil {
		t.Skip("no iPhone SDK")
	}
	flags := "-isysroot " + strings.TrimSpace(string(sdk)) + " -arch arm64 -miphoneos-version-min=17.0"
	return append(os.Environ(), "GOOS=ios", "GOARCH=arm64", "CGO_ENABLED=1", "GOFLAGS=-p=4", "CC="+strings.TrimSpace(string(clang)),
		"CGO_CFLAGS="+flags, "CGO_LDFLAGS="+flags)
}

func goTool(t *testing.T, env []string, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", args...)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

func TestIOSArchive(t *testing.T) {
	if testing.Short() {
		t.Skip("runs the go tool")
	}
	env := iosEnv(t)
	deps := goTool(t, env, "list", "-deps", "-f", "{{if not .Standard}}{{.ImportPath}}{{end}}", ".")
	seen := 0
	for _, p := range strings.Fields(deps) {
		seen++
		ok := false
		for _, a := range iosAllowed {
			ok = ok || strings.HasPrefix(p, a) || p == strings.TrimSuffix(a, "/")
		}
		for _, b := range iosBanned {
			ok = ok && !strings.Contains(p, b)
		}
		if !ok {
			t.Errorf("the phone core depends on %s", p)
		}
	}
	if seen < 10 {
		t.Fatalf("go list named %d packages", seen)
	}
	dir := t.TempDir()
	archive := filepath.Join(dir, "writ.a")
	goTool(t, env, "build", "-buildmode=c-archive", "-trimpath", "-ldflags=-s -w", "-o", archive, ".")
	h, err := os.ReadFile(filepath.Join(dir, "writ.h"))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"WritFree", "WritKeys", "WritInspect", "WritStart", "WritStop", "WritWake", "WritPathChanged", "WritWaitChange", "WritReload", "WritStatus", "WritReset", "WritJoinStart", "WritJoinConfirm", "WritJoinCancel"} {
		if !strings.Contains(string(h), f+"(") {
			t.Errorf("the header has no %s", f)
		}
	}
	for _, f := range []string{"WritSign", "WritDescribe", "WritPublic"} {
		if strings.Contains(string(h), f+"(") {
			t.Errorf("the header exports %s", f)
		}
	}
	if strings.Contains(string(h), "WritSleep") {
		t.Error("the header has WritSleep")
	}
	stub := filepath.Join(dir, "stub.c")
	if err := os.WriteFile(stub, []byte(linkStub), 0o600); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "writ.bin")
	var cc, flags string
	for _, e := range env {
		if v, ok := strings.CutPrefix(e, "CC="); ok {
			cc = v
		}
		if v, ok := strings.CutPrefix(e, "CGO_CFLAGS="); ok {
			flags = v
		}
	}
	args := append(strings.Fields(flags), "-I"+dir, stub, archive, "-framework", "CoreFoundation", "-framework", "Security", "-lresolv", "-o", bin)
	if out, err := exec.Command(cc, args...).CombinedOutput(); err != nil {
		t.Fatalf("link: %v\n%s", err, out)
	}
	a, err1 := os.Stat(archive)
	l, err2 := os.Stat(bin)
	if err := errors.Join(err1, err2); err != nil {
		t.Fatal(err)
	}
	t.Logf("archive %d KiB, linked %d KiB", a.Size()>>10, l.Size()>>10)
	if l.Size() > maxLinked {
		t.Fatalf("the linked binary has %d bytes, more than %d", l.Size(), maxLinked)
	}
}

const (
	maxLinked = 12 << 20
	linkStub  = `#include "writ.h"
int main(void) { uint8_t *o; size_t n; WritKeys(&o, &n); WritStatus(&o, &n); WritStart(0, 0, 0, 0, 0, -1, &o, &n); WritWake(); WritPathChanged(); WritWaitChange(0, 0); WritReload(&o, &n); WritStop(); WritReset(0, &o, &n); return 0; }
`
)

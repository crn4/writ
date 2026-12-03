package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	ndkVersion = "30.0.16248370"
	maxLibrary = 12 << 20
)

var (
	allowed = []string{"github.com/crn4/writ/", "filippo.io/edwards25519", "github.com/hdevalence/ed25519consensus", "github.com/oasisprotocol/curve25519-voi",
		"golang.org/x/crypto/", "golang.org/x/sys/", "golang.org/x/net/", "golang.zx2c4.com/wireguard/"}
	banned = []string{"cometbft", "prometheus", "goleveldb", "gogoproto", "/agent/run", "gvisor"}
)

func ndk(t *testing.T) (cc, nm string) {
	t.Helper()
	sdk := os.Getenv("ANDROID_HOME")
	if sdk == "" {
		home, _ := os.UserHomeDir()
		sdk = filepath.Join(home, "Library", "Android", "sdk")
	}
	host := "linux-x86_64"
	if runtime.GOOS == "darwin" {
		host = "darwin-x86_64"
	}
	bin := filepath.Join(sdk, "ndk", ndkVersion, "toolchains", "llvm", "prebuilt", host, "bin")
	cc, nm = filepath.Join(bin, "aarch64-linux-android31-clang"), filepath.Join(bin, "llvm-nm")
	if _, err := os.Stat(cc); err != nil {
		t.Skip("no NDK " + ndkVersion)
	}
	return cc, nm
}

func run(t *testing.T, env []string, name string, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return string(out)
}

func TestAndroidLibrary(t *testing.T) {
	if testing.Short() {
		t.Skip("runs the go tool")
	}
	cc, nm := ndk(t)
	env := append(os.Environ(), "GOOS=android", "GOARCH=arm64", "CGO_ENABLED=1", "GOFLAGS=-p=4", "CC="+cc)
	deps := run(t, env, "go", "list", "-deps", "-f", "{{if not .Standard}}{{.ImportPath}}{{end}}", ".")
	seen := 0
	for _, p := range strings.Fields(deps) {
		seen++
		ok := slices.ContainsFunc(allowed, func(a string) bool { return strings.HasPrefix(p, a) || p == strings.TrimSuffix(a, "/") })
		if !ok || slices.ContainsFunc(banned, func(b string) bool { return strings.Contains(p, b) }) {
			t.Errorf("the phone core depends on %s", p)
		}
	}
	if seen < 10 {
		t.Fatalf("go list named %d packages", seen)
	}
	lib := filepath.Join(t.TempDir(), "libwrit.so")
	run(t, env, "go", "build", "-buildmode=c-shared", "-trimpath", "-ldflags=-s -w -extldflags=-Wl,-z,max-page-size=16384", "-o", lib, ".")
	st, err := os.Stat(lib)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("library %d KiB", st.Size()>>10)
	if st.Size() > maxLibrary {
		t.Fatalf("the library has %d bytes, more than %d", st.Size(), maxLibrary)
	}
	var exported []string
	for _, line := range strings.Split(run(t, nil, nm, "-D", "--defined-only", lib), "\n") {
		f := strings.Fields(line)
		if len(f) == 3 && strings.HasPrefix(f[2], "Java_de_klementev_writ_Core_") {
			exported = append(exported, strings.TrimPrefix(f[2], "Java_de_klementev_writ_Core_"))
		}
	}
	src, err := os.ReadFile(filepath.Join("..", "..", "..", "android", "app", "src", "main", "java", "de", "klementev", "writ", "Core.kt"))
	if err != nil {
		t.Fatal(err)
	}
	var declared []string
	for _, m := range regexp.MustCompile(`external fun (\w+)\(`).FindAllStringSubmatch(string(src), -1) {
		declared = append(declared, m[1])
	}
	slices.Sort(exported)
	slices.Sort(declared)
	if len(declared) < 10 || !slices.Equal(exported, declared) {
		t.Fatalf("the library exports %v, Core.kt declares %v", exported, declared)
	}
}

func TestModifiedUTF8(t *testing.T) {
	for in, want := range map[string]string{
		"plain":         "plain",
		"name ä":        "name ä",
		"emoji 📱":       "emoji ?",
		"nul \x00 byte": "nul ? byte",
		"bad \xff byte": "bad ? byte",
	} {
		if got := modifiedUTF8(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

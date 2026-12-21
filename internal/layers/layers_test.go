package layers

import (
	"bufio"
	"bytes"
	"context"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

const module = "github.com/crn4/writ"

var (
	heading     = regexp.MustCompile(`^## (\d+)\. `)
	row         = regexp.MustCompile("^\\| `([a-z0-9/_-]+)` \\|")
	coreAllowed = []string{"bytes", "cmp", "crypto", "crypto/ecdsa", "crypto/ed25519", "crypto/elliptic", "crypto/sha256", "encoding/asn1", "encoding/binary",
		"encoding/hex", "errors", "filippo.io/edwards25519", "github.com/hdevalence/ed25519consensus", "hash", "io", "math", "math/big", "math/bits", "net/netip",
		"slices", "strconv", "strings", "sync/atomic"}
	cliUsers = []string{"agent/clichain", "cmd/writ"}
)

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func readMap(t *testing.T, root string) map[string]int {
	t.Helper()
	f, err := os.Open(filepath.Join(root, "docs", "packages.md"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	layers, layer := map[string]int{}, -1
	s := bufio.NewScanner(f)
	for s.Scan() {
		if m := heading.FindStringSubmatch(s.Text()); m != nil {
			layer, _ = strconv.Atoi(m[1])
			continue
		}
		if m := row.FindStringSubmatch(s.Text()); m != nil {
			if layer < 0 {
				t.Fatalf("%s is listed before any layer", m[1])
			}
			if _, dup := layers[m[1]]; dup {
				t.Fatalf("%s is listed twice", m[1])
			}
			layers[m[1]] = layer
		}
	}
	if err := s.Err(); err != nil || len(layers) < 50 {
		t.Fatalf("the package map has %d packages: %v", len(layers), err)
	}
	return layers
}

const allTags = "live,stand,nat,macstand,snapstand,retainshort,standunchecked"

var listRuns = []struct{ goos, tags string }{
	{"darwin", allTags}, {"linux", allTags}, {"android", allTags}, {"ios", allTags}, {"windows", allTags},
	{"darwin", "testrulesnext"}, {"linux", "testrulesnext"}, {"darwin", "race"}, {"linux", "race"},
}

type pkg struct {
	path    string
	imports []string
	tests   []string
}

func add(to []string, from string) []string {
	for _, i := range strings.Fields(from) {
		if !slices.Contains(to, i) {
			to = append(to, i)
		}
	}
	return to
}

func list(t *testing.T, root string) []pkg {
	t.Helper()
	seen := map[string]pkg{}
	for _, run := range listRuns {
		goos := run.goos
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		cmd := exec.CommandContext(ctx, "go", "list", "-e", "-tags", run.tags, "-f", "{{.ImportPath}}|{{join .Imports \" \"}}|{{join .TestImports \" \"}} {{join .XTestImports \" \"}}", "./...")
		cmd.Dir = root
		cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH=arm64", "CGO_ENABLED=1", "GOFLAGS=-p=1")
		var stderr strings.Builder
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		cancel()
		if err != nil {
			t.Fatalf("go list for %s, tags %s: %v\n%s", goos, run.tags, err, stderr.String())
		}
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			f := strings.Split(line, "|")
			if len(f) != 3 || f[0] != module && !strings.HasPrefix(f[0], module+"/") {
				continue
			}
			p := seen[f[0]]
			p.path = f[0]
			p.imports = add(p.imports, f[1])
			p.tests = add(p.tests, f[2])
			seen[f[0]] = p
		}
	}
	out := make([]pkg, 0, len(seen))
	for _, p := range seen {
		out = append(out, p)
	}
	return out
}

func short(path string) string {
	return strings.TrimPrefix(strings.TrimPrefix(path, module), "/")
}

func TestLayers(t *testing.T) {
	root := repoRoot(t)
	layers := readMap(t, root)
	pkgs := list(t, root)
	found := map[string]bool{}
	byName := map[string]pkg{}
	for _, p := range pkgs {
		byName[short(p.path)] = p
	}
	for _, p := range pkgs {
		name := short(p.path)
		found[name] = true
		own, ok := layers[name]
		if !ok {
			t.Errorf("%s is not in docs/packages.md", name)
			continue
		}
		anchor := name == "anchor" || strings.HasPrefix(name, "anchor/") || name == "cmd/writ-anchor"
		for _, imp := range p.imports {
			switch {
			case imp == module || strings.HasPrefix(imp, module+"/"):
				dep := short(imp)
				l, ok := layers[dep]
				switch {
				case !ok:
					t.Errorf("%s imports %s, which is not in docs/packages.md", name, dep)
				case dep == "agent/clichain" && name != "cmd/writ":
					t.Errorf("%s imports agent/clichain; only the writ command uses it", name)
				case ok && l > own:
					t.Errorf("%s (layer %d) imports %s (layer %d)", name, own, dep, l)
				case ok && own == 1 && l != 1:
					t.Errorf("%s is in the core and imports %s (layer %d)", name, dep, l)
				case ok && l == 5 && own != 5 && !slices.Contains(cliUsers, name):
					t.Errorf("%s imports %s; only the CLI uses its packages", name, dep)
				case !anchor && own < 8 && (dep == "anchor" || strings.HasPrefix(dep, "anchor/")):
					t.Errorf("%s imports %s; only the anchor uses the anchor's packages", name, dep)
				}
			case own == 1 && !slices.Contains(coreAllowed, imp):
				t.Errorf("%s is in the core and imports %s", name, imp)
			case strings.Contains(imp, "cometbft") && !anchor:
				t.Errorf("%s imports %s; only the anchor may use CometBFT", name, imp)
			case strings.HasPrefix(imp, "golang.zx2c4.com/wireguard") && own < 6:
				t.Errorf("%s (layer %d) imports %s; only applications use WireGuard", name, own, imp)
			case (own <= 5 || slices.Contains(libraryHelpers, name)) && !library(imp, nil):
				t.Errorf("%s (layer %d) imports %s; the library layers and %v use only %v besides the standard library", name, own, imp, libraryHelpers, libraryModules)
			}
		}
		if own <= 5 || slices.Contains(libraryHelpers, name) {
			for _, imp := range p.tests {
				if more := libraryTests[name]; !library(imp, more) {
					also := ""
					if len(more) > 0 {
						also = ", and the tests of " + name + " also " + strings.Join(more, ", ")
					}
					t.Errorf("the tests of %s (layer %d) import %s; the library layers and %v use only %v besides the standard library%s", name, own, imp, libraryHelpers, libraryModules, also)
				}
			}
		}
	}
	for name := range layers {
		if !found[name] {
			t.Errorf("docs/packages.md lists %s, which does not exist", name)
		}
	}
	closure := map[string]bool{}
	var walk func(string)
	walk = func(name string) {
		if closure[name] {
			return
		}
		closure[name] = true
		for _, imp := range byName[name].imports {
			if imp == module || strings.HasPrefix(imp, module+"/") {
				walk(short(imp))
			}
		}
	}
	walk("fold")
	for name, l := range layers {
		if (l == 1) != closure[name] {
			t.Errorf("%s: layer %d, but in the fold's closure: %v; the core is exactly the fold and what it imports", name, l, closure[name])
		}
	}
}

var libraryModules = []string{"filippo.io/edwards25519", "github.com/hdevalence/ed25519consensus", "github.com/oasisprotocol/curve25519-voi", "golang.org/x/crypto", "golang.org/x/sys"}

var libraryHelpers = []string{"internal/opgen", "internal/tmpbin", "internal/layers", "roster/rostertest"}

var libraryTests = map[string][]string{"follow": {"github.com/cometbft/cometbft"}}

func library(imp string, more []string) bool {
	in := func(m string) bool { return imp == m || strings.HasPrefix(imp, m+"/") }
	return imp == module || strings.HasPrefix(imp, module+"/") || !thirdParty(imp) || slices.ContainsFunc(libraryModules, in) || slices.ContainsFunc(more, in)
}

func thirdParty(imp string) bool {
	first, _, _ := strings.Cut(imp, "/")
	return strings.Contains(first, ".")
}

var anchorClientValue = regexp.MustCompile(`(^|[^*\w.])http\.\s*(Client|Transport)\b|\*http\.\s*(Client|Transport)\{`)

var anchorClientCalls = []string{"http.DefaultClient", "http.DefaultTransport", "http.Get(", "http.Post(", "http.PostForm(", "http.Head(", "CheckRedirect", "rpchttp.New(", "rpchttp.NewWithTimeout(", "rpchttp.NewWithClient("}

var anchorClientOwners = []string{"anchortls/client.go", "anchor/service.go"}

func TestAnchorClientsComeFromAnchortls(t *testing.T) {
	root := repoRoot(t)
	layers := readMap(t, root)
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		if d.IsDir() {
			if rel != "." && (strings.HasPrefix(d.Name(), ".") || strings.HasPrefix(d.Name(), "_") || d.Name() == "testdata" || rel == "private" || rel == "model" || layers[filepath.ToSlash(rel)] == 8) {
				return filepath.SkipDir
			}
			return nil
		}
		rel = filepath.ToSlash(rel)
		if !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") || slices.Contains(anchorClientOwners, rel) {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if m := anchorClientValue.FindSubmatch(b); m != nil {
			t.Errorf("%s makes an http.%s; HTTP clients come from anchortls.NewClient", rel, string(m[2])+string(m[3]))
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, b, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, imp := range f.Imports {
			if p, _ := strconv.Unquote(imp.Path.Value); p == "net/http" && imp.Name != nil && imp.Name.Name != "http" {
				t.Errorf("%s imports net/http as %s; the HTTP client check reads http. only", rel, imp.Name.Name)
			}
		}
		for _, c := range anchorClientCalls {
			if strings.Contains(string(b), c) {
				t.Errorf("%s uses %s; HTTP clients come from anchortls.NewClient", rel, c)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestNodesCheckAnchorsOnTheGatesClock(t *testing.T) {
	root := repoRoot(t)
	for _, dir := range []string{"agent", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			fn := ""
			for i, line := range strings.Split(string(b), "\n") {
				if strings.HasPrefix(line, "func ") {
					fn = line
				}
				if strings.Contains(line, "anchortls.Client(") && strings.Contains(line, "time.Now") && !strings.Contains(fn, "snapshotSources(") {
					rel, _ := filepath.Rel(root, path)
					t.Errorf("%s:%d checks an anchor's certificate on the wall clock; a node's transport takes the gate's time (only the snapshot transport, snapshotSources, takes the wall clock)", filepath.ToSlash(rel), i+1)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestRelayLinksNoNodePlan(t *testing.T) {
	root := repoRoot(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	for _, goos := range []string{"linux", "darwin"} {
		cmd := exec.CommandContext(ctx, "go", "list", "-deps", "./cmd/writ-relay")
		var stderr bytes.Buffer
		cmd.Dir, cmd.Env, cmd.Stderr = root, append(os.Environ(), "GOOS="+goos, "GOARCH=arm64", "CGO_ENABLED=0", "GOFLAGS=-p=1"), &stderr
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("go list for %s: %v\n%s", goos, err, stderr.String())
		}
		deps := strings.Fields(string(out))
		if !slices.Contains(deps, module+"/agent/relayd") {
			t.Fatalf("go list for %s did not list the relay's packages", goos)
		}
		for _, dep := range deps {
			if slices.Contains([]string{module + "/filter", module + "/dns", module + "/agent/members", module + "/intro", module + "/agent/nodeplan"}, dep) {
				t.Errorf("the relay (%s) links %s; it forwards packets and needs no node's plan", goos, dep)
			}
		}
	}
}

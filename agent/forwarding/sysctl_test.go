//go:build unix

package forwarding

import (
	"errors"
	"github.com/crn4/writ/agent/nft/nfttest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/crn4/writ/agent/nft"
)

type fakeProc struct {
	root    string
	batches int
	last    []byte
	fail    error
}

func newProc(t *testing.T, values map[string]string) *fakeProc {
	root := t.TempDir()
	for p, v := range values {
		full := filepath.Join(root, p)
		os.MkdirAll(filepath.Dir(full), 0o755)
		if err := os.WriteFile(full, []byte(v+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return &fakeProc{root: root}
}

func (f *fakeProc) apply(bt *nft.Batch) error {
	f.batches++
	f.last = bt.Bytes()
	return f.fail
}

func (f *fakeProc) get(t *testing.T, p string) string {
	v, err := read(filepath.Join(f.root, p))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func (f *fakeProc) set(p, v string) { os.WriteFile(filepath.Join(f.root, p), []byte(v), 0o644) }

var startValues = map[string]string{
	"net/ipv4/ip_forward":                   "0",
	"net/ipv6/conf/all/forwarding":          "0",
	"net/ipv4/conf/all/accept_source_route": "1",
	"net/ipv6/conf/eth0/accept_ra":          "1",
	"net/ipv6/conf/eth1/accept_ra":          "0",
	"net/ipv6/conf/all/accept_ra":           "1",
	"net/ipv6/conf/default/accept_ra":       "1",
}

func TestSysctls(t *testing.T) {
	proc := newProc(t, startValues)
	state := filepath.Join(t.TempDir(), "state")
	in := newInstalled(state, proc.root, proc.apply)
	if err := in.install(live()); err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]string{"net/ipv4/ip_forward": "1", "net/ipv6/conf/all/forwarding": "1", "net/ipv4/conf/all/accept_source_route": "0",
		"net/ipv6/conf/eth0/accept_ra": "2", "net/ipv6/conf/eth1/accept_ra": "0", "net/ipv6/conf/all/accept_ra": "1", "net/ipv6/conf/default/accept_ra": "1"} {
		if got := proc.get(t, p); got != want {
			t.Errorf("%s = %s, want %s", p, got, want)
		}
	}
	if _, err := os.Stat(state); err != nil {
		t.Fatal("no state written before the changes")
	}
	proc.set("net/ipv6/conf/all/forwarding", "1")
	crashed := newInstalled(state, proc.root, proc.apply)
	if err := crashed.install(live()); err != nil {
		t.Fatal(err)
	}
	proc.set("net/ipv4/conf/all/accept_source_route", "7")
	if err := crashed.Remove(); err != nil {
		t.Fatal(err)
	}
	if proc.get(t, "net/ipv4/ip_forward") != "0" || proc.get(t, "net/ipv6/conf/eth0/accept_ra") != "1" {
		t.Fatal("a restart after a crash did not restore the values from before the first start")
	}
	if proc.get(t, "net/ipv4/conf/all/accept_source_route") != "7" {
		t.Fatal("a value set by someone else was overwritten")
	}
	if _, err := os.Stat(state); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the state outlived Remove")
	}
	if proc.batches != 3 {
		t.Fatalf("%d rule batches, want install, install and removal", proc.batches)
	}
}

func TestSysctlsFailClosed(t *testing.T) {
	proc := newProc(t, startValues)
	proc.fail = errors.New("no netfilter")
	in := newInstalled(filepath.Join(t.TempDir(), "state"), proc.root, proc.apply)
	if err := in.install(live()); err == nil {
		t.Fatal("installed without rules")
	}
	if proc.get(t, "net/ipv4/ip_forward") != "0" {
		t.Fatal("forwarding turned on without the rules")
	}
	link := filepath.Join(t.TempDir(), "link")
	os.Symlink(filepath.Join(t.TempDir(), "elsewhere"), link)
	proc.fail = nil
	in = newInstalled(link, proc.root, proc.apply)
	if err := in.install(live()); err == nil {
		t.Fatal("followed a link for the state file")
	}
	if proc.get(t, "net/ipv4/ip_forward") != "0" {
		t.Fatal("forwarding turned on without a state file")
	}
	bad := filepath.Join(t.TempDir(), "state")
	os.WriteFile(bad, []byte(`[{"path":"/etc/passwd","before":"x","wrote":"1"}]`), 0o600)
	in = newInstalled(bad, proc.root, proc.apply)
	if err := in.install(live()); err != nil {
		t.Fatal(err)
	}
	if in.savedAt("/etc/passwd") >= 0 {
		t.Fatal("a state entry outside the network sysctls was trusted")
	}
	in.Remove()
}

func TestSysctlsTwoCrashes(t *testing.T) {
	proc := newProc(t, startValues)
	state := filepath.Join(t.TempDir(), "state")
	if err := newInstalled(state, proc.root, proc.apply).install(live()); err != nil {
		t.Fatal(err)
	}
	if err := newInstalled(state, proc.root, proc.apply).install(live()); err != nil {
		t.Fatal(err)
	}
	third := newInstalled(state, proc.root, proc.apply)
	if err := third.install(live()); err != nil {
		t.Fatal(err)
	}
	third.Remove()
	for p, v := range startValues {
		if got := proc.get(t, p); got != v {
			t.Errorf("%s = %s after two crashes, want %s", p, got, v)
		}
	}
}

func TestSysctlsKeepAnInterfaceThatWasAway(t *testing.T) {
	proc := newProc(t, startValues)
	state := filepath.Join(t.TempDir(), "state")
	if err := newInstalled(state, proc.root, proc.apply).install(live()); err != nil {
		t.Fatal(err)
	}
	away := filepath.Join(proc.root, "net/ipv6/conf/eth0")
	parked := away + ".parked"
	os.Rename(away, parked)
	second := newInstalled(state, proc.root, proc.apply)
	if err := second.install(live()); err != nil {
		t.Fatal(err)
	}
	os.Rename(parked, away)
	second.Remove()
	if got := proc.get(t, "net/ipv6/conf/eth0/accept_ra"); got != "1" {
		t.Fatalf("an interface away during a restart kept accept_ra %s", got)
	}
}

func TestSysctlsWithoutIPv6(t *testing.T) {
	proc := newProc(t, map[string]string{"net/ipv4/ip_forward": "0", "net/ipv4/conf/all/accept_source_route": "1"})
	in := newInstalled(filepath.Join(t.TempDir(), "state"), proc.root, proc.apply)
	if err := in.install(live()); err != nil {
		t.Fatal(err)
	}
	if proc.get(t, "net/ipv4/ip_forward") != "1" {
		t.Fatal("IPv4 forwarding off on a host without IPv6")
	}
	in.Remove()
}

func TestIsolationFollowsTheHost(t *testing.T) {
	isolated := func(b []byte, fam string) bool {
		rs := nfttest.Rules(b)[Table+"/forward"]
		for i, r := range rs {
			if r == "nfproto == "+fam+" iifname != writ9 oifname != writ9 drop" {
				return i > 0 && rs[i-1] == "nfproto == "+fam+" mark & 00200000 == 00200000 accept"
			}
		}
		return false
	}
	proc := newProc(t, startValues)
	in := newInstalled(filepath.Join(t.TempDir(), "state"), proc.root, proc.apply)
	if err := in.install(live()); err != nil {
		t.Fatal(err)
	}
	if !isolated(proc.last, "02") || !isolated(proc.last, "0a") {
		t.Fatal("a host that did not forward got forwarding between its other interfaces")
	}
	bridge := nfttest.Rules(proc.last)
	for chain, want := range map[string]string{
		"switched": "mark & ffdfffff ^ 00200000 set mark",
		"leaving":  "mark & ffdfffff set mark",
		"arriving": "mark & ffdfffff set mark",
	} {
		if len(bridge[Table+"/"+chain]) != 1 || bridge[Table+"/"+chain][0] != want {
			t.Errorf("chain %s: %v, want %q", chain, bridge[Table+"/"+chain], want)
		}
	}
	in.Remove()
	router := map[string]string{}
	for k, v := range startValues {
		router[k] = v
	}
	router["net/ipv4/ip_forward"] = "1"
	proc = newProc(t, router)
	in = newInstalled(filepath.Join(t.TempDir(), "state"), proc.root, proc.apply)
	if err := in.install(live()); err != nil {
		t.Fatal(err)
	}
	if isolated(proc.last, "02") || !isolated(proc.last, "0a") {
		t.Fatal("a router's own IPv4 forwarding was cut, or IPv6 left open")
	}
	in.Remove()
}

func TestStateSavedBeforeAnyChange(t *testing.T) {
	proc := newProc(t, startValues)
	state := filepath.Join(t.TempDir(), "state")
	in := newInstalled(state, proc.root, proc.apply)
	var first []byte
	called := false
	put := in.put
	in.put = func(p, v string) error {
		if !called {
			called = true
			first, _ = os.ReadFile(state)
		}
		return put(p, v)
	}
	if err := in.install(live()); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"ip_forward", "conf/all/forwarding", "accept_source_route", "eth0/accept_ra"} {
		if !strings.Contains(string(first), p) {
			t.Errorf("%s not saved before the first change: %s", p, first)
		}
	}
	in.Remove()
}

func TestRestartPutsBackOwnRA(t *testing.T) {
	proc := newProc(t, startValues)
	state := filepath.Join(t.TempDir(), "state")
	if err := newInstalled(state, proc.root, proc.apply).install(live()); err != nil {
		t.Fatal(err)
	}
	proc.set("net/ipv6/conf/eth0/accept_ra", "0")
	again := newInstalled(state, proc.root, proc.apply)
	if err := again.install(live()); err != nil {
		t.Fatal(err)
	}
	if got := proc.get(t, "net/ipv6/conf/eth0/accept_ra"); got != "2" {
		t.Fatalf("a restart left accept_ra %s on an interface it had set", got)
	}
	again.Remove()
}

func TestPartialFailureRestores(t *testing.T) {
	proc := newProc(t, startValues)
	state := filepath.Join(t.TempDir(), "state")
	in := newInstalled(state, proc.root, proc.apply)
	put, n := in.put, 0
	in.put = func(p, v string) error {
		if n++; n == 3 {
			return errors.New("read-only")
		}
		return put(p, v)
	}
	if err := in.install(live()); err == nil {
		t.Fatal("a failed write was not reported")
	}
	for p, v := range startValues {
		if got := proc.get(t, p); got != v {
			t.Errorf("%s = %s after a failed install, want %s", p, got, v)
		}
	}
	if _, err := os.Stat(state); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the state outlived a failed install")
	}
	if proc.batches != 2 {
		t.Fatalf("%d rule batches, want the install and its removal", proc.batches)
	}
}

func kernel(proc *fakeProc, put func(string, string) error) func(string, string) error {
	return func(p, v string) error {
		if err := put(p, v); err != nil {
			return err
		}
		if p == filepath.Join(proc.root, "net/ipv4/ip_forward") {
			redirects := map[string]string{"1": "0", "0": "1"}[v]
			proc.set("net/ipv4/conf/all/accept_redirects", redirects)
			proc.set("net/ipv4/conf/default/forwarding", v)
			proc.set("net/ipv4/conf/eth0/forwarding", v)
		}
		return nil
	}
}

func hardened() map[string]string {
	v := map[string]string{"net/ipv4/conf/all/accept_redirects": "0", "net/ipv4/conf/default/forwarding": "0", "net/ipv4/conf/eth0/forwarding": "1"}
	for k, x := range startValues {
		v[k] = x
	}
	return v
}

func TestKernelSideEffectsRestored(t *testing.T) {
	proc := newProc(t, hardened())
	in := newInstalled(filepath.Join(t.TempDir(), "state"), proc.root, proc.apply)
	in.put = kernel(proc, in.put)
	if err := in.install(live()); err != nil {
		t.Fatal(err)
	}
	if err := in.Remove(); err != nil {
		t.Fatal(err)
	}
	for p, want := range hardened() {
		if got := proc.get(t, p); got != want {
			t.Errorf("%s = %s after Remove, want %s", p, got, want)
		}
	}
}

func TestFailedRestoreKeepsTheTable(t *testing.T) {
	proc := newProc(t, startValues)
	state := filepath.Join(t.TempDir(), "state")
	in := newInstalled(state, proc.root, proc.apply)
	if err := in.install(live()); err != nil {
		t.Fatal(err)
	}
	put := in.put
	in.put = func(p, v string) error {
		if strings.HasSuffix(p, "ip_forward") {
			return errors.New("read-only")
		}
		return put(p, v)
	}
	if err := in.Remove(); err == nil {
		t.Fatal("a failed restore was not reported")
	}
	if proc.batches != 1 {
		t.Fatal("the table was removed while forwarding stayed on")
	}
	if _, err := os.Stat(state); err != nil {
		t.Fatal("the state was dropped after a failed restore")
	}
}

func TestFailedSaveKeepsTheTable(t *testing.T) {
	proc := newProc(t, startValues)
	in := newInstalled(filepath.Join(t.TempDir(), "missing", "state"), proc.root, proc.apply)
	if err := in.install(live()); err == nil {
		t.Fatal("installed without a state")
	}
	if proc.batches != 1 || proc.get(t, "net/ipv4/ip_forward") != "0" {
		t.Fatal("a failed save removed the table or changed a value")
	}
}

func TestVanishingInterface(t *testing.T) {
	proc := newProc(t, startValues)
	in := newInstalled(filepath.Join(t.TempDir(), "state"), proc.root, proc.apply)
	put := in.put
	in.put = func(p, v string) error {
		if strings.Contains(p, "/eth0/") {
			return os.ErrNotExist
		}
		return put(p, v)
	}
	if err := in.install(live()); err != nil {
		t.Fatalf("an interface gone during install failed it: %v", err)
	}
	in.Remove()
}

func TestMarkMustBeOneBit(t *testing.T) {
	for _, m := range []uint32{0, 3, 0x3000} {
		c := live()
		c.Mark = m
		proc := newProc(t, startValues)
		if err := newInstalled(filepath.Join(t.TempDir(), "state"), proc.root, proc.apply).install(c); !errors.Is(err, ErrMark) || proc.batches != 0 {
			t.Errorf("mark %#x: %v", m, err)
		}
	}
}

func TestOrderOfWrites(t *testing.T) {
	proc := newProc(t, startValues)
	in := newInstalled(filepath.Join(t.TempDir(), "state"), proc.root, proc.apply)
	var order []string
	put := in.put
	in.put = func(p, v string) error {
		order = append(order, strings.TrimPrefix(p, proc.root+"/net/"))
		return put(p, v)
	}
	if err := in.install(live()); err != nil {
		t.Fatal(err)
	}
	want := "ipv6/conf/eth0/accept_ra ipv6/conf/all/forwarding ipv4/conf/all/accept_source_route ipv4/ip_forward"
	if strings.Join(order, " ") != want {
		t.Fatalf("writes %v", order)
	}
	order = nil
	in.Remove()
	if !strings.HasPrefix(strings.Join(order, " "), "ipv4/ip_forward") || !slices.Contains(order, "ipv4/conf/all/accept_source_route") {
		t.Fatalf("restores %v", order)
	}
}

func everyInterface(proc *fakeProc, put func(string, string) error) func(string, string) error {
	return func(p, v string) error {
		if err := put(p, v); err != nil {
			return err
		}
		if p == filepath.Join(proc.root, "net/ipv4/ip_forward") {
			proc.set("net/ipv4/conf/all/accept_redirects", map[string]string{"1": "0", "0": "1"}[v])
			all, _ := filepath.Glob(filepath.Join(proc.root, "net/ipv4/conf/*/forwarding"))
			for _, f := range all {
				os.WriteFile(f, []byte(v), 0o644)
			}
		}
		return nil
	}
}

func TestInterfaceBornDuringACrashedRun(t *testing.T) {
	proc := newProc(t, hardened())
	state := filepath.Join(t.TempDir(), "state")
	first := newInstalled(state, proc.root, proc.apply)
	first.put = everyInterface(proc, first.put)
	if err := first.install(live()); err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Join(proc.root, "net/ipv4/conf/ppp0"), 0o755)
	proc.set("net/ipv4/conf/ppp0/forwarding", "1")
	second := newInstalled(state, proc.root, proc.apply)
	second.put = everyInterface(proc, second.put)
	if err := second.install(live()); err != nil {
		t.Fatal(err)
	}
	if err := second.Remove(); err != nil {
		t.Fatal(err)
	}
	if got := proc.get(t, "net/ipv4/conf/ppp0/forwarding"); got != "0" {
		t.Fatalf("an interface born during the crashed run kept forwarding %s", got)
	}
	if got := proc.get(t, "net/ipv4/conf/eth0/forwarding"); got != "1" {
		t.Fatalf("an interface that forwarded before the first run lost it: %s", got)
	}
}

func TestRouterDropsAStaleBridgeTable(t *testing.T) {
	router := map[string]string{}
	for k, v := range startValues {
		router[k] = v
	}
	router["net/ipv4/ip_forward"], router["net/ipv6/conf/all/forwarding"] = "1", "1"
	proc := newProc(t, router)
	var families []byte
	in := newInstalled(filepath.Join(t.TempDir(), "state"), proc.root, func(bt *nft.Batch) error {
		b := bt.Bytes()
		families = append(families, b[36])
		return nil
	})
	if err := in.install(live()); err != nil {
		t.Fatal(err)
	}
	if len(families) != 2 || families[0] != nft.FamilyBridge {
		t.Fatalf("batches by first command family %v: a stale bridge table would stay", families)
	}
}

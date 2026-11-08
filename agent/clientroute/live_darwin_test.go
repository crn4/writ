//go:build live

package clientroute

import (
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/crn4/writ/agent/pf"
	"github.com/crn4/writ/agent/rtsock"
)

func liveRules() pf.Rules {
	return pf.Rules{Tun: "utun99", Child: 1, Network: netip.MustParsePrefix("fd01:203:405::/48"), V4: netip.MustParseAddr("100.64.0.9"),
		V6: netip.MustParseAddr("fd01:203:405::9"), DNSPort: 53, Resolvers: []netip.Addr{netip.MustParseAddr("9.9.9.9")},
		Bridges: []pf.Bridge{{Name: "bridge100", Subnets: []netip.Prefix{netip.MustParsePrefix("192.168.64.0/24")}}}}
}

func root(t *testing.T) *pf.Ctl {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	return &pf.Ctl{Timeout: 10 * time.Second}
}

func TestLivePfParsesTheExitRuleset(t *testing.T) {
	k := root(t)
	k.Anchor = "writtest"
	defer k.Clear()
	r := liveRules()
	r.Exit = true
	if err := k.Load(r.Text()); err != nil {
		t.Fatal(err)
	}
	loaded, err := k.Loaded()
	if err != nil {
		t.Fatal(err)
	}
	t.Log("\n" + loaded)
	if n := strings.Count(loaded, "route-to"); n != 4 {
		t.Errorf("%d route-to rules after pfctl expanded udp/tcp, want 4", n)
	}
	if strings.Count(loaded, "! <writ-nodns4>") != 2 || strings.Count(loaded, "! <writ-nodns6>") != 2 || !pf.Killing(loaded) {
		t.Error("the table negations or the kill switch are not as written")
	}
	out, err := exec.Command("/sbin/pfctl", "-q", "-a", "writtest", "-t", "writ-nodns4", "-T", "show").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "9.9.9.9") || !strings.Contains(string(out), "100.64.0.0/10") {
		t.Fatalf("table: %v %s", err, out)
	}
	if err := k.Clear(); err != nil {
		t.Fatal(err)
	}
	if loaded, _ := k.Loaded(); strings.TrimSpace(loaded) != "" {
		t.Fatalf("left behind:\n%s", loaded)
	}
}

var (
	counters       = regexp.MustCompile(`Packets: (\d+)`)
	toCarrierGrade = regexp.MustCompile(` to 100\.64\.0\.0/10( |$)`)
)

func packets(t *testing.T, k *pf.Ctl, prefix string) int {
	out, err := exec.Command("/sbin/pfctl", "-q", "-a", pf.Anchor, "-vsr").CombinedOutput()
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(out), "\n")
	for i, l := range lines {
		if l = strings.TrimSpace(l); strings.HasPrefix(l, prefix) && toCarrierGrade.MatchString(l) && i+1 < len(lines) {
			if m := counters.FindStringSubmatch(lines[i+1]); m != nil {
				n, _ := strconv.Atoi(m[1])
				return n
			}
		}
	}
	t.Fatalf("no rule %q to 100.64.0.0/10 in\n%s", prefix, out)
	return 0
}

func send(to string) {
	c, err := net.Dial("udp4", to)
	if err != nil {
		return
	}
	c.Write([]byte("x"))
	c.Close()
}

func TestLiveGuardDropsOthersAndPassesTheChild(t *testing.T) {
	k := root(t)
	if loaded, _ := k.Loaded(); strings.TrimSpace(loaded) != "" {
		t.Fatalf("the agent's anchor is in use:\n%q", loaded)
	}
	st, err := k.Status()
	if err != nil || !st.Enabled || !st.Hooked(false) {
		t.Skipf("pf is not enabled with the system anchors: %+v %v", st, err)
	}
	defer k.Clear()
	r := liveRules()
	if err := k.Load(r.Text()); err != nil {
		t.Fatal(err)
	}
	block := "block drop out quick inet from any"
	before := packets(t, k, block)
	send("100.64.0.1:9")
	if packets(t, k, block) == before {
		t.Fatal("a packet from another user to the network left outside the tunnel")
	}
	r.Child = 0
	if err := k.Load(r.Text()); err != nil {
		t.Fatal(err)
	}
	pass := "pass out quick inet proto udp from any"
	before = packets(t, k, pass)
	send("100.64.0.1:9")
	if packets(t, k, pass) == before {
		t.Fatal("the child's packet did not pass")
	}
}

func TestLiveRoutes(t *testing.T) {
	root(t)
	lo, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Fatal(err)
	}
	p := netip.MustParsePrefix("198.18.77.0/24")
	if err := rtsock.Add(p, lo.Index); err != nil {
		t.Fatal(err)
	}
	have, _ := rtsock.Dump()
	add, del := rtsock.Plan(nil, lo.Index, have)
	if len(add) != 0 || len(del) != 1 || del[0] != p {
		rtsock.Delete(p, lo.Index)
		t.Fatalf("our route not seen: %v", del)
	}
	if err := rtsock.Delete(p, lo.Index); err != nil {
		t.Fatal(err)
	}
	have, _ = rtsock.Dump()
	if ours := rtsock.Ours(have, lo.Index); len(ours) != 0 {
		t.Fatalf("left behind: %v", ours)
	}
}

func TestLiveToken(t *testing.T) {
	k := root(t)
	tok, err := k.Enable()
	if err != nil {
		t.Fatal(err)
	}
	refs, _ := k.References()
	if !pf.Referenced(refs, tok) {
		t.Fatalf("token %s not referenced:\n%s", tok, refs)
	}
	if err := k.Release(tok); err != nil {
		t.Fatal(err)
	}
	if refs, _ := k.References(); pf.Referenced(refs, tok) {
		t.Fatal("the token stayed after release")
	}
}

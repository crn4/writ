package clientroute

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/crn4/writ/agent/nft"
	"github.com/crn4/writ/agent/nft/nfttest"
	"github.com/crn4/writ/params"
)

func rulesetConfig() *Config {
	return &Config{Table: 0x7772, Priority: 5100, UID: 991, Interface: "writ0", Network: params.ULA{0xfd, 1, 2, 3, 4, 5}, DNSPort: 53, BridgeMark: 0x2000}
}

func guardInput(pinned6, pinned4 string) []string {
	out := []string{"iifname == lo accept", "iifname == writ0 accept", nfttest.Src("fd01:203:405::/48") + " drop"}
	if pinned6 != "" {
		out = append(out, nfttest.Dst(pinned6+"/128")+" drop")
	}
	if pinned4 != "" {
		out = append(out, nfttest.Dst(pinned4+"/32")+" drop")
	}
	return append(out, nfttest.Src("100.64.0.0/10")+" ct state & 06000000 == 00000000 drop")
}

var bridgeReply = "iifname == virbr0 " + nfttest.Src("192.168.122.0/24") + " " + nfttest.Dst("100.64.0.9/32") + " ct direction == 01 ct original ip daddr & ffffff00 == c0a87a00 accept"

var guardForward = []string{"oifname == writ0 accept", nfttest.Dst("100.64.0.0/10") + " drop", nfttest.Dst("fd01:203:405::/48") + " drop"}

func TestRulesetExit(t *testing.T) {
	w := &Want{Prefixes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}, Exit: true, V4: netip.MustParseAddr("100.64.0.9"), V6: netip.MustParseAddr("fd01:203:405::9")}
	got := nfttest.Rules(Ruleset(rulesetConfig(), w, &Kernel{DHCP: true, Physical: []string{"eth0"}, Virtual: []Bridge{{"virbr0", []netip.Prefix{netip.MustParsePrefix("192.168.122.0/24")}}}}, 1).Bytes())
	net4, net6 := nfttest.Dst("100.64.0.0/10"), nfttest.Dst("fd01:203:405::/48")
	want := map[string][]string{
		"writ-guard/output":   {"oifname == lo accept", "oifname == writ0 accept", "skuid == df030000 accept", "nfproto == 02 l4proto == 11 payload 2/0/2 == 0044 payload 2/2/2 == 0043 accept", net4 + " drop", net6 + " drop"},
		"writ-guard/arriving": slices.Insert(guardInput("fd01:203:405::9", "100.64.0.9"), 3, bridgeReply),
		"writ-guard/forward":  guardForward,
		"writ-exit/output": {"oifname == lo accept", "oifname == writ0 accept", "skuid == df030000 accept", "oifname == virbr0 " + nfttest.Dst("192.168.122.0/24") + " accept",
			"nfproto == 02 l4proto == 11 payload 2/0/2 == 0044 payload 2/2/2 == 0043 accept",
			"l4proto == 11 payload 2/0/2 == 0222 payload 2/2/2 == 0223 " + nfttest.Dst("ff02::1:2/128") + " accept",
			"nfproto == 0a l4proto == 3a payload 2/0/1 == 85 accept", "nfproto == 0a l4proto == 3a payload 2/0/1 == 87 accept",
			"nfproto == 0a l4proto == 3a payload 2/0/1 == 88 accept", "nfproto == 0a l4proto == 3a payload 2/0/1 == 8f accept", "drop"},
		"writ-exit/forward": {"iifname == writ0 ct state & 06000000 != 00000000 accept", "oifname == writ0 accept", "iifname == virbr0 oifname == virbr0 accept",
			"mark & 00200000 == 00200000 accept", "drop"},
		"writ-exit/switched": {"oifname == eth0 drop", "mark & ffdfffff ^ 00200000 set mark"},
		"writ-exit/leaving":  {"mark & ffdfffff set mark"},
		"writ-exit/arriving": {"mark & ffdfffff set mark"},
	}
	skip4 := "nfproto == 02 payload 1/16/4 & ff000000 != 7f000000 nfproto == 02 payload 1/16/4 & ffc00000 != 64400000"
	skip6 := "nfproto == 0a payload 1/24/16 & ffffffffffffffffffffffffffffffff != 00000000000000000000000000000001 nfproto == 0a payload 1/24/16 & ffffffffffff00000000000000000000 != fd010203040500000000000000000000"
	for _, r := range []struct{ skip, proto, to string }{
		{skip4, "11", "64400009"}, {skip4, "06", "64400009"}, {skip6, "11", "fd010203040500000000000000000009"}, {skip6, "06", "fd010203040500000000000000000009"},
	} {
		fam := "2"
		if len(r.to) == 32 {
			fam = "10"
		}
		want["writ-exit/redirect"] = append(want["writ-exit/redirect"], "skuid != df030000 "+r.skip+" l4proto == "+r.proto+" payload 2/2/2 == 0035 load "+r.to+" load r2 0035 nat 1 family "+fam+" addr r1 port r2")
	}
	compare(t, got, want)
	chains := nfttest.Chains(Ruleset(rulesetConfig(), w, &Kernel{DHCP: true}, 1).Bytes())
	for name, def := range map[string]string{
		"writ-guard/output": "filter hook 3 priority 0 policy 1", "writ-guard/arriving": "filter hook 0 priority -150 policy 1", "writ-guard/forward": "filter hook 2 priority 0 policy 1",
		"writ-exit/output": "filter hook 3 priority 0 policy 1", "writ-exit/forward": "filter hook 2 priority 0 policy 1",
		"writ-exit/redirect": "nat hook 3 priority -100 policy 1", "writ-exit/arriving": "filter hook 0 priority -350 policy 1",
		"writ-exit/switched": "filter hook 2 priority -200 policy 1", "writ-exit/leaving": "filter hook 4 priority 300 policy 1",
	} {
		if chains[name] != def {
			t.Errorf("chain %s: %q, want %q", name, chains[name], def)
		}
	}
}

func compare(t *testing.T, got, want map[string][]string) {
	t.Helper()
	for k := range got {
		if _, ok := want[k]; !ok {
			t.Errorf("unexpected chain %s: %v", k, got[k])
		}
	}
	for k, rs := range want {
		if fmt.Sprint(got[k]) != fmt.Sprint(rs) {
			t.Errorf("chain %s:\n%v\nwant\n%v", k, got[k], rs)
		}
	}
}

func TestRulesetClientRoutes(t *testing.T) {
	w := &Want{Prefixes: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")}, V4: netip.MustParseAddr("100.64.0.9")}
	got := nfttest.Rules(Ruleset(rulesetConfig(), w, &Kernel{DHCP: true}, 1).Bytes())
	net4, net6 := nfttest.Dst("100.64.0.0/10"), nfttest.Dst("fd01:203:405::/48")
	compare(t, got, map[string][]string{
		"writ-guard/output":   {"oifname == lo accept", "oifname == writ0 accept", "skuid == df030000 accept", "nfproto == 02 l4proto == 11 payload 2/0/2 == 0044 payload 2/2/2 == 0043 accept", net4 + " drop", net6 + " drop", nfttest.Dst("10.1.0.0/16") + " drop"},
		"writ-guard/arriving": guardInput("", "100.64.0.9"),
		"writ-guard/forward":  guardForward,
	})
}

func TestRulesetWithoutDHCPExemption(t *testing.T) {
	w := &Want{Prefixes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}, Exit: true}
	got := nfttest.Rules(Ruleset(rulesetConfig(), w, &Kernel{}, 1).Bytes())
	for _, r := range got["writ-exit/output"] {
		if strings.Contains(r, "0044") || strings.Contains(r, "0222") {
			t.Fatalf("a DHCP exemption while any user may bind low ports: %s", r)
		}
	}
	if len(got["writ-exit/redirect"]) != 0 {
		t.Fatal("a redirect without a pinned address")
	}
	if got := nfttest.Rules(GuardOnly(rulesetConfig(), &Want{}, false, 1).Bytes()); len(got["writ-guard/output"]) != 5 || len(got["writ-guard/arriving"]) != 4 || len(got) != 3 {
		t.Fatalf("guard only: %v", got)
	}
	if got := nfttest.Rules(GuardOnly(rulesetConfig(), &Want{V4: netip.MustParseAddr("100.64.0.9")}, false, 1).Bytes()); len(got["writ-guard/arriving"]) != 5 {
		t.Fatalf("guard only: %v", got)
	}
}

func TestRemoval(t *testing.T) {
	b := Removal(1).Bytes()
	for _, name := range []string{Guard, Exit} {
		if !strings.Contains(string(b), name) {
			t.Fatalf("removal leaves %s", name)
		}
	}
	if !strings.Contains(string(BridgeRemoval(1).Bytes()), Exit) {
		t.Fatal("bridge removal leaves the bridge exit table")
	}
}

func TestRulesetBridgeOnlyUnderExit(t *testing.T) {
	w := &Want{Prefixes: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")}}
	if n := strings.Count(string(Ruleset(rulesetConfig(), w, &Kernel{}, 1).Bytes()), Exit); n != 2 {
		t.Fatalf("the exit table is named %d times without exit (only its inet removal)", n)
	}
}

func TestLocalPrefix(t *testing.T) {
	c := rulesetConfig()
	for _, x := range []struct {
		p  string
		ok bool
	}{
		{"172.17.0.0/16", true}, {"192.168.122.0/24", true}, {"10.88.0.0/16", true}, {"fd00:d0c::/64", true},
		{"10.0.0.0/7", false}, {"8.8.8.0/24", false}, {"2001:4860::/64", false}, {"100.64.1.0/24", false},
		{"fd01:203:405::/64", false}, {"fc00::/40", false}, {"169.254.0.0/16", false},
	} {
		if LocalPrefix(c, netip.MustParsePrefix(x.p)) != x.ok {
			t.Errorf("%s: got %v", x.p, !x.ok)
		}
	}
}

func TestGuardLetsForwardedRepliesToClients(t *testing.T) {
	w := &Want{V6: netip.MustParseAddr("fd01:203:405::9"), V4: netip.MustParseAddr("100.64.0.9")}
	for _, r := range nfttest.Rules(GuardOnly(rulesetConfig(), w, false, 1).Bytes())["writ-guard/arriving"] {
		if strings.Contains(r, nfttest.Dst("fd01:203:405::/48")) {
			t.Fatalf("arriving packets to every network address are dropped, also replies a no-SNAT gateway forwards to clients: %s", r)
		}
	}
}

func TestGuardLetsRootRenewDHCP(t *testing.T) {
	dh := "nfproto == 02 l4proto == 11 payload 2/0/2 == 0044 payload 2/2/2 == 0043 accept"
	with := nfttest.Rules(GuardOnly(rulesetConfig(), &Want{}, true, 1).Bytes())["writ-guard/output"]
	if !slices.Contains(with, dh) || slices.Index(with, dh) > slices.Index(with, nfttest.Dst("100.64.0.0/10")+" drop") {
		t.Fatalf("a renewal to a DHCP server in 100.64.0.0/10 is dropped: %v", with)
	}
	if slices.Contains(nfttest.Rules(GuardOnly(rulesetConfig(), &Want{}, false, 1).Bytes())["writ-guard/output"], dh) {
		t.Fatal("DHCP passes while any user may bind its ports")
	}
}

func TestGuardLetsOnlyRepliesFromALocalBridgeUnderExit(t *testing.T) {
	pinned := Want{V4: netip.MustParseAddr("100.64.0.9"), V6: netip.MustParseAddr("fd01:203:405::9")}
	k := &Kernel{Virtual: []Bridge{{"virbr0", []netip.Prefix{netip.MustParsePrefix("192.168.122.0/24")}}, {"empty", nil}, {"docker0", []netip.Prefix{netip.MustParsePrefix("fd00:d0c::/64")}}}}
	reply6 := "iifname == docker0 " + nfttest.Src("fd00:d0c::/64") + " " + nfttest.Dst("fd01:203:405::9/128") + " ct direction == 01 ct original ip6 daddr & ffffffffffffffff0000000000000000 == fd000d0c000000000000000000000000 accept"
	exit := pinned
	exit.Exit, exit.Prefixes = true, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
	routes := pinned
	routes.Prefixes = []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")}
	no4 := exit
	no4.V4 = netip.Addr{}
	for _, c := range []struct {
		name string
		b    *nft.Batch
		want []string
	}{
		{"exit", Ruleset(rulesetConfig(), &exit, k, 1), []string{reply6, bridgeReply}},
		{"client routes", Ruleset(rulesetConfig(), &routes, k, 1), nil},
		{"exit without a pinned IPv4", Ruleset(rulesetConfig(), &no4, k, 1), []string{reply6}},
		{"guard only", GuardOnly(rulesetConfig(), &exit, false, 1), nil},
	} {
		var got []string
		for _, r := range nfttest.Rules(c.b.Bytes())["writ-guard/arriving"] {
			if strings.Contains(r, "accept") && !strings.HasPrefix(r, "iifname == lo") && !strings.HasPrefix(r, "iifname == writ0") {
				got = append(got, r)
			}
		}
		slices.Sort(got)
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: accepts past the tunnel\n%v\nwant\n%v", c.name, got, c.want)
		}
	}
}

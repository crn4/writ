package forwarding

import (
	"strings"
	"testing"

	"github.com/crn4/writ/agent/nft/nfttest"
)

func TestRulesetMeaning(t *testing.T) {
	got := nfttest.Rules(Batch(live(), 1).Bytes())
	syn := "l4proto == 06 payload 2/13/1 & 06 == 02 maxseg > "
	want := map[string][]string{
		"input": {
			"iifname == writ9 " + nfttest.Dst("fd01:203:405::/48") + " accept",
			"iifname == writ9 " + nfttest.Dst("100.64.0.0/10") + " accept",
			"iifname == writ9 drop",
		},
		"forward": {
			"iifname == writ9 nfproto == 02 " + syn + "04d8 load 04d8 set maxseg",
			"iifname == writ9 nfproto == 0a " + syn + "04c4 load 04c4 set maxseg",
			"oifname == writ9 nfproto == 02 " + syn + "04d8 load 04d8 set maxseg",
			"oifname == writ9 nfproto == 0a " + syn + "04c4 load 04c4 set maxseg",
			"iifname == writ9 oifname == writ9 drop",
		},
		"postrouting": {
			"iifname == writ9 oifname != writ9 " + strings.Replace(nfttest.Dst("fd01:203:405::/48"), "1/24/16", "1/8/16", 1) + " masquerade",
			"iifname == writ9 oifname != writ9 " + strings.Replace(nfttest.Dst("100.64.0.0/10"), "1/16/4", "1/12/4", 1) + " masquerade",
		},
	}
	for _, p := range []string{"fd01:203:405::/48", "0.0.0.0/8", "127.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
		"::/128", "::1/128", "::ffff:0:0/96", "fe80::/10", "ff00::/8"} {
		want["forward"] = append(want["forward"], "iifname == writ9 "+nfttest.Dst(p)+" drop")
	}
	want["forward"] = append(want["forward"],
		"iifname == writ9 accept",
		"oifname == writ9 ct state & 01000000 != 00000000 drop",
		"oifname == writ9 ct state & 06000000 != 00000000 accept",
		"oifname == writ9 drop")
	for chain, rs := range want {
		chain = Table + "/" + chain
		if strings.Join(got[chain], "\n") != strings.Join(rs, "\n") {
			t.Errorf("chain %s:\n%s\nwant\n%s", chain, strings.Join(got[chain], "\n"), strings.Join(rs, "\n"))
		}
	}
}

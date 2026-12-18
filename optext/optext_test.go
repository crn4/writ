package optext_test

import (
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/optext"
)

func TestMain(m *testing.M) {
	time.Local = time.UTC
	os.Exit(m.Run())
}

func TestStampLocal(t *testing.T) {
	defer func(l *time.Location) { time.Local = l }(time.Local)
	time.Local = time.FixedZone("CET", 3600)
	if got, want := optext.Stamp(1794241224), "2026-11-09 17:20:24 CET (@1794241224)"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

var golden = []struct{ name, want string }{
	{"grant by root with a label", "grant by root, counter 7, valid until 2026-01-01 00:00:00 UTC (@1767225600), chain writ-test\n  subject 1db1e04a6b8d6e8a9f8e9062dc30a29ebbcb7514e2d0a019aec1fa360a058dc0 (new subject alice)\n  caps grant:lab|lab/db/*,enroll:ops/*,enroll-own:home,rule:lab,route:lab,route-own,pool:ci\n  limits nodes 10, devices 3, facts 100; term 2027-01-01 00:00:00 UTC (@1798761600)\n"},
	{"grant in an era", "grant by 4b6bdb10519233f238582c1f3ecef57727e74fd9165f3f083a5b94f135753cf8 in era 1db1e04a6b8d6e8a9f8e9062dc30a29ebbcb7514e2d0a019aec1fa360a058dc0:3, counter 7, valid until 2026-01-01 00:00:00 UTC (@1767225600), chain writ-test\n  subject 257e58432b336e4db0c40297e4b3d1a46387970790c9719e9c7e53146c6a405c\n  caps route-own\n  limits nodes 0, devices 0, facts 0; term 1970-01-01 00:00:01 UTC (@1)\n"},
	{"grant without caps", "grant by 1db1e04a6b8d6e8a9f8e9062dc30a29ebbcb7514e2d0a019aec1fa360a058dc0, counter 7, valid until 2026-01-01 00:00:00 UTC (@1767225600), chain writ-test\n  subject 4b6bdb10519233f238582c1f3ecef57727e74fd9165f3f083a5b94f135753cf8\n  caps none\n  limits nodes 0, devices 0, facts 0; term 1970-01-01 00:00:00 UTC (@0)\n"},
	{"extend", "extend by 1db1e04a6b8d6e8a9f8e9062dc30a29ebbcb7514e2d0a019aec1fa360a058dc0 in era 1db1e04a6b8d6e8a9f8e9062dc30a29ebbcb7514e2d0a019aec1fa360a058dc0:3, counter 7, valid until 2026-01-01 00:00:00 UTC (@1767225600), chain writ-test\n  era 4b6bdb10519233f238582c1f3ecef57727e74fd9165f3f083a5b94f135753cf8:2 to term 2027-01-15 08:00:00 UTC (@1800000000)\n"},
	{"revoke-era", "revoke-era by 1db1e04a6b8d6e8a9f8e9062dc30a29ebbcb7514e2d0a019aec1fa360a058dc0 in era 1db1e04a6b8d6e8a9f8e9062dc30a29ebbcb7514e2d0a019aec1fa360a058dc0:3, valid until 2026-01-01 00:00:00 UTC (@1767225600), chain writ-test\n  era root:1\n"},
	{"revoke-subject", "revoke-subject by root, valid until 2026-01-01 00:00:00 UTC (@1767225600), chain writ-test\n  subject 257e58432b336e4db0c40297e4b3d1a46387970790c9719e9c7e53146c6a405c\n"},
	{"enroll personal, tags, IPv4, replace", "enroll by 1db1e04a6b8d6e8a9f8e9062dc30a29ebbcb7514e2d0a019aec1fa360a058dc0 in era 1db1e04a6b8d6e8a9f8e9062dc30a29ebbcb7514e2d0a019aec1fa360a058dc0:3, counter 7, valid until 2026-01-01 00:00:00 UTC (@1767225600), chain writ-test\n  node 361992fd413c1a2ecf4ab741d5779b62990de3fb66d4b332ce1602aa189db532 named laptop, WireGuard ab000000000000000000000000000000000000000000000000000000000000cd\n  personal device of 1db1e04a6b8d6e8a9f8e9062dc30a29ebbcb7514e2d0a019aec1fa360a058dc0\n  tags lab,lab/web\n  IPv4 100.64.0.9\n  replaces 1db1e04a6b8d6e8a9f8e9062dc30a29ebbcb7514e2d0a019aec1fa360a058dc0:4.0, transfer of the name and address true\n"},
	{"enroll in an area, replace without transfer", "enroll by 4b6bdb10519233f238582c1f3ecef57727e74fd9165f3f083a5b94f135753cf8 in era 1db1e04a6b8d6e8a9f8e9062dc30a29ebbcb7514e2d0a019aec1fa360a058dc0:3, counter 7, valid until 2026-01-01 00:00:00 UTC (@1767225600), chain writ-test\n  node c128c1582b527379bb12342c3ce57b4229e4d61fda1416d9174eec57fe9d54f7 named srv-1, WireGuard 0000000000000000000000000000000000000000000000000000000000000000\n  area ops/eu\n  replaces 4b6bdb10519233f238582c1f3ecef57727e74fd9165f3f083a5b94f135753cf8:1.2, transfer of the name and address false\n"},
	{"pool", "pool by 1db1e04a6b8d6e8a9f8e9062dc30a29ebbcb7514e2d0a019aec1fa360a058dc0 in era 1db1e04a6b8d6e8a9f8e9062dc30a29ebbcb7514e2d0a019aec1fa360a058dc0:3, counter 7, valid until 2026-01-01 00:00:00 UTC (@1767225600), chain writ-test\n  pool key ea34875fbaa793b94db6ee747b86c87856d302cd84f6cb19a7341bc229e3a0e1 for area ci, tags ci/runner\n  50 members\n"},
	{"pool without tags", "pool by 1db1e04a6b8d6e8a9f8e9062dc30a29ebbcb7514e2d0a019aec1fa360a058dc0 in era 1db1e04a6b8d6e8a9f8e9062dc30a29ebbcb7514e2d0a019aec1fa360a058dc0:3, counter 7, valid until 2026-01-01 00:00:00 UTC (@1767225600), chain writ-test\n  pool key ea34875fbaa793b94db6ee747b86c87856d302cd84f6cb19a7341bc229e3a0e1 for area ci, tags none\n  0 members\n"},
	{"assert tag", "assert by 1db1e04a6b8d6e8a9f8e9062dc30a29ebbcb7514e2d0a019aec1fa360a058dc0 in era 1db1e04a6b8d6e8a9f8e9062dc30a29ebbcb7514e2d0a019aec1fa360a058dc0:3, counter 7, valid until 2026-01-01 00:00:00 UTC (@1767225600), chain writ-test\n  tag lab/db on 4b6bdb10519233f238582c1f3ecef57727e74fd9165f3f083a5b94f135753cf8:9.0\n"},
	{"assert allow", "assert by 1db1e04a6b8d6e8a9f8e9062dc30a29ebbcb7514e2d0a019aec1fa360a058dc0 in era 1db1e04a6b8d6e8a9f8e9062dc30a29ebbcb7514e2d0a019aec1fa360a058dc0:3, counter 7, valid until 2026-01-01 00:00:00 UTC (@1767225600), chain writ-test\n  allow @4b6bdb10519233f238582c1f3ecef57727e74fd9165f3f083a5b94f135753cf8 -> lab ports 1,tcp:22,tcp:8000-8080,udp:53 prefixes 10.1.0.0/16,fd7a::/16\n"},
	{"assert allow without ports and prefixes", "assert by 1db1e04a6b8d6e8a9f8e9062dc30a29ebbcb7514e2d0a019aec1fa360a058dc0 in era 1db1e04a6b8d6e8a9f8e9062dc30a29ebbcb7514e2d0a019aec1fa360a058dc0:3, counter 7, valid until 2026-01-01 00:00:00 UTC (@1767225600), chain writ-test\n  allow @root -> @257e58432b336e4db0c40297e4b3d1a46387970790c9719e9c7e53146c6a405c ports none prefixes none\n"},
	{"assert route with DNS", "assert by 1db1e04a6b8d6e8a9f8e9062dc30a29ebbcb7514e2d0a019aec1fa360a058dc0 in era 1db1e04a6b8d6e8a9f8e9062dc30a29ebbcb7514e2d0a019aec1fa360a058dc0:3, counter 7, valid until 2026-01-01 00:00:00 UTC (@1767225600), chain writ-test\n  route 0.0.0.0/0,192.168.1.0/24 via 1db1e04a6b8d6e8a9f8e9062dc30a29ebbcb7514e2d0a019aec1fa360a058dc0:5.1\n  dns 192.168.1.1,fd00::1\n"},
	{"assert route without DNS", "assert by 1db1e04a6b8d6e8a9f8e9062dc30a29ebbcb7514e2d0a019aec1fa360a058dc0 in era 1db1e04a6b8d6e8a9f8e9062dc30a29ebbcb7514e2d0a019aec1fa360a058dc0:3, counter 7, valid until 2026-01-01 00:00:00 UTC (@1767225600), chain writ-test\n  route 2001::/16 via 1db1e04a6b8d6e8a9f8e9062dc30a29ebbcb7514e2d0a019aec1fa360a058dc0:5.1\n"},
	{"assert of an unknown fact kind", "assert by 1db1e04a6b8d6e8a9f8e9062dc30a29ebbcb7514e2d0a019aec1fa360a058dc0 in era 1db1e04a6b8d6e8a9f8e9062dc30a29ebbcb7514e2d0a019aec1fa360a058dc0:3, counter 7, valid until 2026-01-01 00:00:00 UTC (@1767225600), chain writ-test\n"},
	{"retract", "retract by 1db1e04a6b8d6e8a9f8e9062dc30a29ebbcb7514e2d0a019aec1fa360a058dc0 in era 1db1e04a6b8d6e8a9f8e9062dc30a29ebbcb7514e2d0a019aec1fa360a058dc0:3, counter 7, valid until 2026-01-01 00:00:00 UTC (@1767225600), chain writ-test\n  facts 1db1e04a6b8d6e8a9f8e9062dc30a29ebbcb7514e2d0a019aec1fa360a058dc0:2.0,1db1e04a6b8d6e8a9f8e9062dc30a29ebbcb7514e2d0a019aec1fa360a058dc0:2.1\n"},
	{"retire", "retire by 1db1e04a6b8d6e8a9f8e9062dc30a29ebbcb7514e2d0a019aec1fa360a058dc0 in era 1db1e04a6b8d6e8a9f8e9062dc30a29ebbcb7514e2d0a019aec1fa360a058dc0:3, counter 7, valid until 2026-01-01 00:00:00 UTC (@1767225600), chain writ-test\n  node or pool root:1.3\n"},
	{"adopt", "adopt by 1db1e04a6b8d6e8a9f8e9062dc30a29ebbcb7514e2d0a019aec1fa360a058dc0 in era 1db1e04a6b8d6e8a9f8e9062dc30a29ebbcb7514e2d0a019aec1fa360a058dc0:3, counter 7, valid until 2026-01-01 00:00:00 UTC (@1767225600), chain writ-test\n  eras 4b6bdb10519233f238582c1f3ecef57727e74fd9165f3f083a5b94f135753cf8:1\n  facts 4b6bdb10519233f238582c1f3ecef57727e74fd9165f3f083a5b94f135753cf8:4.0\n"},
	{"adopt nothing", "adopt by 1db1e04a6b8d6e8a9f8e9062dc30a29ebbcb7514e2d0a019aec1fa360a058dc0 in era 1db1e04a6b8d6e8a9f8e9062dc30a29ebbcb7514e2d0a019aec1fa360a058dc0:3, counter 7, valid until 2026-01-01 00:00:00 UTC (@1767225600), chain writ-test\n  eras none\n  facts none\n"},
	{"anchor-set", "anchor-set by root, counter 7, valid until 2026-01-01 00:00:00 UTC (@1767225600), chain writ-test\n  remove validators 0100000000000000000000000000000000000000000000000000000000000000\n  add validator 0200000000000000000000000000000000000000000000000000000000000009 freshness d341830f42a9212c4c9fd0fd5b1189c99363e14675b4339a1cf2418832efdbc0\n"},
	{"anchor-set with addresses", "anchor-set by root, counter 7, valid until 2026-01-01 00:00:00 UTC (@1767225600), chain writ-test\n  remove validators none\n  add validator 0300000000000000000000000000000000000000000000000000000000000000 freshness d341830f42a9212c4c9fd0fd5b1189c99363e14675b4339a1cf2418832efdbc0 at 203.0.113.7:26662 p2p 26656 node ab000000000000000000000000000000000000cd,validator 0400000000000000000000000000000000000000000000000000000000000000 freshness 0411aea542e535ab200058ce3a6951d00b2b2c02a1c3a4197fefeadfc38c2126 at [2001:db8::7]:443 p2p 26656 node 0102030000000000000000000000000000000000\n"},
	{"root-keys", "root-keys by root, counter 7, valid until 2026-01-01 00:00:00 UTC (@1767225600), chain writ-test\n  root keys 0411aea542e535ab200058ce3a6951d00b2b2c02a1c3a4197fefeadfc38c2126,b6806a7bedc62e77831050b49ef2e0d3c07507e3ae447e74a77cec64a60528bf, threshold 2\n"},
	{"an unknown kind", "kind 5 by 1db1e04a6b8d6e8a9f8e9062dc30a29ebbcb7514e2d0a019aec1fa360a058dc0, counter 7, valid until 2026-01-01 00:00:00 UTC (@1767225600), chain writ-test\n"},
	{"a kind beyond the names", "kind 200 by 1db1e04a6b8d6e8a9f8e9062dc30a29ebbcb7514e2d0a019aec1fa360a058dc0, counter 7, valid until 2026-01-01 00:00:00 UTC (@1767225600), chain writ-test\n"},
}

func TestOp(t *testing.T) {
	cases := opCases()
	if len(cases) != len(golden) {
		t.Fatalf("%d cases, %d golden texts", len(cases), len(golden))
	}
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if golden[i].name != c.name {
				t.Fatalf("golden %q for case %q", golden[i].name, c.name)
			}
			if got := optext.Op(&c.op, optext.Key); got != golden[i].want {
				t.Fatalf("got\n%q\nwant\n%q", got, golden[i].want)
			}
		})
	}
}

func TestOpNames(t *testing.T) {
	names := map[op.KeyID]string{pub(1).ID(): "alice", pub(2).ID(): "bob", pub(4).ID(): "laptop"}
	name := func(id op.KeyID) string {
		if n, ok := names[id]; ok {
			return n
		}
		return optext.Key(id)
	}
	for i, c := range opCases() {
		t.Run(c.name, func(t *testing.T) {
			want := golden[i].want
			for id, n := range names {
				want = strings.ReplaceAll(want, hex.EncodeToString(id[:]), n)
			}
			if got := optext.Op(&c.op, name); got != want {
				t.Fatalf("got\n%q\nwant\n%q", got, want)
			}
		})
	}
}

func TestKey(t *testing.T) {
	id := pub(1).ID()
	for _, tc := range []struct {
		id   op.KeyID
		want string
	}{
		{op.KeyID{}, "root"},
		{id, hex.EncodeToString(id[:])},
	} {
		if got := optext.Key(tc.id); got != tc.want {
			t.Fatalf("%x: %q, want %q", tc.id, got, tc.want)
		}
	}
}

func TestAction(t *testing.T) {
	for _, tc := range []struct {
		name string
		act  op.Action
		ok   bool
	}{
		{"grant", op.ActGrant, true},
		{"enroll", op.ActEnroll, true},
		{"enroll-own", op.ActEnrollOwn, true},
		{"rule", op.ActRule, true},
		{"route", op.ActRoute, true},
		{"route-own", op.ActRouteOwn, true},
		{"pool", op.ActPool, true},
		{"", 0, false},
		{"Grant", 0, false},
		{"revoke", 0, false},
	} {
		act, ok := optext.ParseAction(tc.name)
		if act != tc.act || ok != tc.ok {
			t.Fatalf("%q: %d %v, want %d %v", tc.name, act, ok, tc.act, tc.ok)
		}
		if ok && optext.Action(act) != tc.name {
			t.Fatalf("%d named %q, want %q", act, optext.Action(act), tc.name)
		}
	}
	for _, a := range []op.Action{0, 4, 9, 255} {
		if got := optext.Action(a); got != "" {
			t.Fatalf("action %d named %q", a, got)
		}
	}
}

func TestShown(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"invite: rejected: plain", "invite: rejected: plain"},
		{"two\nlines\twith a tab", "two\nlines\twith a tab"},
		{"anchor said \x1b[2J\x1b]0;title\x07 done", "anchor said ?[2J?]0;title? done"},
		{"carriage\rreturn and \x00 nul and \x7f del", "carriage?return and ? nul and ? del"},
		{"c1 \u009b31m and bidi \u202eevil", "c1 ?31m and bidi ?evil"},
		{"unicode пароль ✓", "unicode пароль ✓"},
		{"raw c1 \x9b31m byte", "raw c1 \ufffd31m byte"},
		{"line\u2028separator", "line?separator"},
	} {
		if got := optext.Shown(c.in); got != c.want {
			t.Errorf("%q: %q, want %q", c.in, got, c.want)
		}
	}
}

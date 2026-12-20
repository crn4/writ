package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/crn4/writ/draft"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/invite"
	"github.com/crn4/writ/op"
)

func TestInviteRefusesBadFlags(t *testing.T) {
	s := newShell(t)
	for _, tc := range []struct {
		args string
		want error
		text string
	}{
		{"extra", nil, "unexpected"},
		{"-bundle f", nil, "-bundle"},
		{"-personal", nil, "-personal"},
		{"-ipv4 1.2.3", ErrValue, ""},
		{"", nil, "no chain"},
		{"-as a -era root:1 -area t1", nil, "no chain"},
	} {
		_, err := s.exec("invite " + tc.args)
		if tc.want != nil && !errors.Is(err, tc.want) || tc.text != "" && (err == nil || !strings.Contains(err.Error(), tc.text)) {
			t.Errorf("%q: %v", tc.args, err)
		}
	}
}

func TestDecide(t *testing.T) {
	boom := errors.New("boom")
	for _, tc := range []struct {
		name             string
		commit, sync     error
		anchorOK, inside bool
		want             verdict
	}{
		{"applied", nil, nil, true, true, added},
		{"applied although the anchor refused", nil, nil, false, true, added},
		{"applied with a later sync error", nil, boom, true, true, added},
		{"refused and not applied", nil, nil, false, false, refused},
		{"committed but not verified", nil, nil, true, false, unknown},
		{"no anchor answered", boom, nil, false, false, unknown},
		{"refused but the chain is not reachable", nil, ErrUnreachable, false, false, unknown},
		{"refused but the sync failed", nil, boom, false, false, unknown},
	} {
		if got := decide(tc.commit, tc.sync, tc.anchorOK, tc.inside); got != tc.want {
			t.Errorf("%s: %d, want %d", tc.name, got, tc.want)
		}
	}
}

func TestCodePromptEndsWithTheInvitation(t *testing.T) {
	r, w := io.Pipe()
	defer w.Close()
	e := &Env{Out: io.Discard, In: r}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	ended := make(chan error, 1)
	go func() {
		_, err := e.readCode(ctx, "code: ")
		ended <- err
	}()
	select {
	case err := <-ended:
		if !errors.Is(err, invite.ErrExpired) {
			t.Fatalf("got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the prompt outlives the invitation")
	}
	r2, w2 := io.Pipe()
	defer w2.Close()
	e.In = r2
	go fmt.Fprintln(w2, " 123456 ")
	if got, err := e.readCode(context.Background(), "code: "); err != nil || got != "123456" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestEnrolledChecksTheNode(t *testing.T) {
	s := newShell(t, "a", "srv", "other")
	s.grant("root", "", "a", adminCaps, 2, "6d")
	s.block("dev block")
	s.enroll("a", "root:1", "srv", "t1", "t1")
	s.block("dev block")
	l, err := s.e.ledger()
	if err != nil {
		t.Fatal(err)
	}
	author, _ := s.e.id("a")
	era, _ := s.e.eraRef("root:1")
	area, _ := parsePath("t1")
	draftOf := func(node string, counter uint64) *draft.Draft {
		pub, err := s.e.public(node)
		if err != nil {
			t.Fatal(err)
		}
		o := op.Op{ChainID: l.State().ChainID(), Author: author, HasEra: true, Era: era, Counter: counter, NotAfter: l.Time() + 60, Kind: op.KindEnroll}
		o.Body.Enroll = op.Enroll{Node: pub, Name: []byte("x"), Owner: op.Owner{Area: area}}
		lim := l.State().Params().Limits
		d, err := draft.New(&o, op.KeyID{}, &lim)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	for _, tc := range []struct {
		node    string
		counter uint64
		want    bool
	}{{"srv", 1, true}, {"other", 1, false}, {"srv", 2, false}} {
		if _, ok := enrolled(l, draftOf(tc.node, tc.counter)); ok != tc.want {
			t.Errorf("%s at %d: %v", tc.node, tc.counter, ok)
		}
	}
}

func TestWhyTaken(t *testing.T) {
	s := newShell(t, "a", "laptop", "phone", "db")
	s.grant("root", "", "a", adminCaps, 3, "6d")
	s.block("dev block")
	s.op("enroll -as a -era root:1 -node db -wg "+s.wgKey()+" -name db -area t1/srv", "a", "db")
	s.block("dev block")
	s.op("enroll -as a -era root:1 -node laptop -wg "+s.wgKey()+" -name laptop -personal -ipv4 100.64.0.5", "a", "laptop")
	s.block("dev block")
	author, _ := s.e.id("a")
	laptop, _ := s.e.public("laptop")
	phone, _ := s.e.public("phone")
	enroll := func(node op.PubKey, name string, ip byte) *op.Enroll {
		en := &op.Enroll{Node: node, Name: []byte(name), Owner: op.Owner{Personal: true, Subject: author}}
		en.WireGuard[0] = 0xee
		if ip != 0 {
			en.IPv4, en.HasIPv4 = [4]byte{100, 64, 0, ip}, true
		}
		return en
	}
	why := func(en *op.Enroll) string { return s.e.whyTaken(s.ledger(), en).Error() }
	for _, tc := range []struct {
		name string
		en   *op.Enroll
		want string
	}{
		{"own key", enroll(laptop, "new", 0), "the device's keys are already in the network (node a:2.0); make new keys"},
		{"name", enroll(phone, "laptop", 0), "the name laptop is held by node a:2.0"},
		{"address", enroll(phone, "phone", 5), "the IPv4 address 100.64.0.5 is held by node a:2.0"},
		{"free", enroll(phone, "phone", 6), fold.ErrTaken.Error()},
		{"personal name beside a server's", enroll(phone, "db", 0), fold.ErrTaken.Error()},
		{"name in an area", func() *op.Enroll {
			en := enroll(phone, "db", 0)
			en.Owner = op.Owner{Area: mustPath(t, "t1/srv")}
			return en
		}(), "the name db is held by node a:1.0"},
	} {
		if got := why(tc.en); !strings.Contains(got, tc.want) {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
	s.op("retire -as a -era root:1 -node a:2.0", "a")
	s.block("dev block")
	if got := why(enroll(phone, "laptop", 0)); !strings.Contains(got, "the name laptop was used by node a:2.0 and is free again at") || !strings.Contains(got, "in 7 days") {
		t.Errorf("quarantine: %q", got)
	}
	if got := why(enroll(phone, "phone", 5)); !strings.Contains(got, "the IPv4 address 100.64.0.5 was used by node a:2.0") {
		t.Errorf("quarantine address: %q", got)
	}
}

func TestFreeIPv4NeverReuses(t *testing.T) {
	s := newShell(t, "a", "laptop", "phone")
	if ip, _ := freeIPv4(s.ledger().State()); ip != [4]byte{100, 64, 0, 1} {
		t.Fatalf("empty network: %v", ip)
	}
	s.grant("root", "", "a", adminCaps, 3, "6d")
	s.block("dev block")
	s.op("enroll -as a -era root:1 -node laptop -wg "+s.wgKey()+" -name laptop -personal -ipv4 100.64.0.1", "a", "laptop")
	s.block("dev block")
	s.op("retire -as a -era root:1 -node a:1.0", "a")
	s.block("dev block")
	if ip, _ := freeIPv4(s.ledger().State()); ip != [4]byte{100, 64, 0, 2} {
		t.Fatalf("after a retired holder: %v", ip)
	}
}

func TestPickKeyAndEra(t *testing.T) {
	s := newShell(t, "a", "b")
	pick := func(f inviteFlags, area string) (*inviter, error) {
		en, err := (&inviteFlags{area: area}).enroll()
		if err != nil {
			t.Fatal(err)
		}
		r := &inviter{e: s.e, l: s.ledger(), flags: f, en: en, life: 600}
		return r, r.pick()
	}
	if _, err := pick(inviteFlags{}, ""); err == nil || !strings.Contains(err.Error(), "no key here") {
		t.Fatalf("no subjects: %v", err)
	}
	s.grant("root", "", "a", adminCaps, 3, "3d")
	s.block("dev block")
	s.grant("root", "", "a", adminCaps, 3, "5d")
	s.block("dev block")
	r, err := pick(inviteFlags{}, "")
	if err != nil || r.name != "a" || r.era.Counter != 2 {
		t.Fatalf("one subject, two eras: %s %+v %v", r.name, r.era, err)
	}
	if !r.en.Owner.Personal || r.en.Owner.Subject != r.author.ID() {
		t.Fatalf("owner %+v", r.en.Owner)
	}
	if r, err = pick(inviteFlags{era: "root:1"}, ""); err != nil || r.era.Counter != 1 {
		t.Fatalf("-era: %+v %v", r.era, err)
	}
	if _, err = pick(inviteFlags{era: "root:9"}, ""); err == nil || !strings.Contains(err.Error(), "not an era of a") {
		t.Fatalf("unknown era: %v", err)
	}
	if _, err = pick(inviteFlags{}, "t9"); err == nil || !strings.Contains(err.Error(), "would refuse an Enroll by a") {
		t.Fatalf("area without the right: %v", err)
	}
	s.grant("root", "", "b", adminCaps, 3, "5d")
	s.block("dev block")
	if _, err = pick(inviteFlags{}, ""); err == nil || !strings.Contains(err.Error(), "several keys here can invite (a, b)") {
		t.Fatalf("two subjects: %v", err)
	}
	if r, err = pick(inviteFlags{as: "b"}, ""); err != nil || r.name != "b" {
		t.Fatalf("-as b: %v", err)
	}
	s.grant("a", "root:2", "b", "enroll-own:t1/*", 3, "4d")
	s.block("dev block")
	if _, err = pick(inviteFlags{as: "b"}, ""); err == nil || !strings.Contains(err.Error(), "different issuers") {
		t.Fatalf("two issuers: %v", err)
	}
}

func TestLeft(t *testing.T) {
	for _, tc := range []struct {
		until, now uint64
		want       string
	}{{10, 20, "0 s"}, {20, 20, "0 s"}, {139, 20, "119 s"}, {140, 20, "2 min"}, {20 + 240, 20, "4 min"}, {20 + 3*3600, 20, "3 hours"}, {20 + 7*86400, 20, "7 days"}} {
		if got := left(tc.until, tc.now); got != tc.want {
			t.Errorf("left(%d, %d) = %q, want %q", tc.until, tc.now, got, tc.want)
		}
	}
}

func TestEntryValid(t *testing.T) {
	s := newShell(t, "a")
	pub, _ := s.e.public("a")
	key := genesis.KeyOf(pub)
	for _, tc := range []struct {
		name string
		n    entryConfig
		ok   bool
	}{
		{"good", entryConfig{URL: "https://192.0.2.1:26658", Server: key, Endpoint: "192.0.2.1:51820", Relay: "192.0.2.1:26662"}, true},
		{"no relay", entryConfig{URL: "https://192.0.2.1:26658", Server: key, Endpoint: "192.0.2.1:51820"}, true},
		{"slash", entryConfig{URL: "https://192.0.2.1:26658/", Server: key, Endpoint: "192.0.2.1:51820"}, false},
		{"no url", entryConfig{Server: key, Endpoint: "192.0.2.1:51820"}, false},
		{"no server", entryConfig{URL: "https://192.0.2.1:26658", Endpoint: "192.0.2.1:51820"}, false},
		{"host name endpoint", entryConfig{URL: "https://192.0.2.1:26658", Server: key, Endpoint: "example.com:51820"}, false},
		{"unspecified endpoint", entryConfig{URL: "https://192.0.2.1:26658", Server: key, Endpoint: "0.0.0.0:51820"}, false},
	} {
		if err := tc.n.valid(); (err == nil) != tc.ok {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

func mustPath(t *testing.T, p string) op.Path {
	t.Helper()
	x, err := parsePath(p)
	if err != nil {
		t.Fatal(err)
	}
	return x
}

func TestInviteNamesSkippedAnchors(t *testing.T) {
	for _, tc := range []struct {
		name  string
		json  bool
		boxes []mailboxAt
		want  string
	}{
		{"in the package's order", false, []mailboxAt{{url: "https://a:1", err: errors.New("down")}, {url: "https://b:1", err: fmt.Errorf("%w: refused", ErrUnreachable)}},
			"no mailbox at https://a:1: down\nno mailbox at https://b:1: chain not reachable: refused\n"},
		{"an anchor's reason is not a terminal command", false, []mailboxAt{{url: "https://a:1\x1b]0;t\x07", err: errors.New("said \x1b[2J\u009b31m\r done")}},
			"no mailbox at https://a:1?]0;t?: said ?[2J?31m? done\n"},
		{"an anchor's reason stays on one line", false, []mailboxAt{{url: "https://a:1\n", err: errors.New("said\nwrit: done\tnow")}},
			"no mailbox at https://a:1?: said?writ: done?now\n"},
		{"one that answered is not named", false, []mailboxAt{{url: "https://a:1"}}, ""},
		{"none with -json", true, []mailboxAt{{url: "https://a:1", err: errors.New("down")}}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out strings.Builder
			r := &inviter{e: &Env{Out: &out}, flags: inviteFlags{json: tc.json}}
			r.skipped(tc.boxes)
			if out.String() != tc.want {
				t.Fatalf("%q, want %q", out.String(), tc.want)
			}
		})
	}
}

func TestNoMailboxNamesEveryAnchor(t *testing.T) {
	err := noMailbox([]mailboxAt{{url: "https://a:1", err: fmt.Errorf("%w: down", ErrUnreachable)}, {url: "https://b:1", err: errors.New("refused")}})
	if !errors.Is(err, ErrUnreachable) || err.Error() != "invite: https://a:1: chain not reachable: down\ninvite: https://b:1: refused" {
		t.Fatalf("%v", err)
	}
}

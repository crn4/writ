package fold

import (
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
)

func rulesNet(t *testing.T, rules uint64, daily uint32) *net {
	t.Helper()
	n := newNetWith(t, 1, func(p *params.Params) { p.DailyOps = daily })
	n.toRules(rules)
	return n
}

func (n *net) eraWith(subject, eraName string, nodes, facts uint32) {
	n.t.Helper()
	err := n.send(call{author: "root", kind: op.KindGrant, sign: []string{subject}, body: func(b *op.Body) {
		b.Grant = op.Grant{Subject: n.pub(subject), Label: []byte(strings.ToLower(subject)), Caps: caps("t1", adminActs...),
			NodeLimit: nodes, DeviceLimit: min(nodes, 64), FactLimit: facts, Term: term(6)}
	}})
	if err != nil {
		n.t.Fatalf("grant %s: %v", subject, err)
	}
	a, cnt := n.lastRef("root")
	n.eras[eraName] = op.EraRef{Author: a, Counter: cnt}
}

func (n *net) allowN(author, era string, count int) (int, error) {
	n.t.Helper()
	for i := range count {
		if err := n.assertAllow(author, era, "t1", "t1"); err != nil {
			return i, err
		}
	}
	return count, nil
}

func TestDailyBudget(t *testing.T) {
	for _, c := range []struct {
		name  string
		rules uint64
		nodes uint32
		want  int
	}{
		{"rules 1: the daily limit", 1, 5, 3},
		{"rules 1: a large era adds nothing", 1, 1000, 3},
		{"rules 2: an era adds its node limit", 2, 5, 8},
		{"rules 2: an era without nodes adds nothing", 2, 0, 3},
		{"rules 2: one node", 2, 1, 4},
	} {
		t.Run(c.name, func(t *testing.T) {
			n := rulesNet(t, c.rules, 3)
			n.eraWith("A", "a", c.nodes, 100)
			if err := n.grant("A", "a", "U", "u", enrT1(), min(c.nodes, 1), term(5)); err != nil {
				t.Fatalf("a sub-era: %v", err)
			}
			got, err := n.allowN("A", "a", c.want)
			if got != c.want-1 || err != ErrDaily {
				t.Fatalf("a Grant and %d operations, then %v; want %d, then %v", got, err, c.want-1, ErrDaily)
			}
			if err := n.revokeEra("A", "a", "u"); err != nil {
				t.Fatalf("a Revoke with the budget spent: %v", err)
			}
			n.tick(1)
			if err := n.assertAllow("A", "a", "t1", "t1"); err != nil {
				t.Fatalf("the next day: %v", err)
			}
		})
	}
}

func TestDailyBudgetCap(t *testing.T) {
	for _, nodes := range []uint32{math.MaxUint32, params.MaxDailyBonus + 1, params.MaxDailyBonus} {
		t.Run(fmt.Sprint(nodes), func(t *testing.T) {
			n := rulesNet(t, 2, 1)
			n.eraWith("A", "a", nodes, 1<<20)
			want := 1 + params.MaxDailyBonus
			got, err := n.allowN("A", "a", want+1)
			if got != want || err != ErrDaily {
				t.Fatalf("%d operations, then %v; want %d, then %v", got, err, want, ErrDaily)
			}
		})
	}
}

func TestDailyBudgetWithoutEra(t *testing.T) {
	for _, c := range []struct {
		rules   uint64
		want    int
		withEra error
	}{{1, 2, ErrDaily}, {2, 2, nil}} {
		t.Run(fmt.Sprint(c.rules), func(t *testing.T) {
			n := rulesNet(t, c.rules, 2)
			n.eraWith("A", "a", 5, 100)
			for _, d := range []string{"d1", "d2", "d3"} {
				n.okErr(n.enroll("A", "a", d, ""))
				n.tick(1)
			}
			got := 0
			var err error
			for _, d := range []string{"d1", "d2", "d3"} {
				if err = n.retire("A", "", d); err != nil {
					break
				}
				got++
			}
			if got != c.want || err != ErrDaily {
				t.Fatalf("%d Retires without an era, then %v; want %d, then %v", got, err, c.want, ErrDaily)
			}
			if err := n.retire("A", "a", "d3"); err != c.withEra {
				t.Fatalf("the same key with its era: %v, want %v", err, c.withEra)
			}
		})
	}
}

func TestDailyBudgetOneCounterPerKey(t *testing.T) {
	n := rulesNet(t, 2, 3)
	n.eraWith("A", "big", 5, 100)
	n.eraWith("B", "b", 5, 100)
	n.okErr(n.grant("B", "b", "A", "small", caps("t1", adminActs...), 1, term(5)))
	n.tick(1)
	got, err := n.allowN("A", "small", 5)
	if got != 4 || err != ErrDaily {
		t.Fatalf("the small era: %d, then %v", got, err)
	}
	got, err = n.allowN("A", "big", 5)
	if got != 4 || err != ErrDaily {
		t.Fatalf("the large era after the small one: %d, then %v", got, err)
	}
}

func TestDailyBudgetOfTheOperationsEra(t *testing.T) {
	n := rulesNet(t, 2, 2)
	n.eraWith("A", "a", 8, 100)
	n.okErr(n.grant("A", "a", "U", "u", caps("t1", adminActs...), 1, term(5)))
	got, err := n.allowN("U", "u", 5)
	if got != 3 || err != ErrDaily {
		t.Fatalf("a sub-era with one node: %d, then %v; want 3 by its own limit, not its issuer's", got, err)
	}
}

func (n *net) sizedGrant(subject string, size int) call {
	n.t.Helper()
	lim := n.s.Control().Params.Limits
	acts := []op.Action{op.ActGrant, op.ActEnroll, op.ActEnrollOwn, op.ActRule, op.ActRoute, op.ActPool}
	build := func(items int, pad []int) call {
		cs := make([]op.Cap, len(acts))
		k := 0
		for i, act := range acts {
			area := make([]op.AreaItem, items)
			for j := range area {
				ls := make([]string, lim.MaxPathDepth)
				for d := range ls {
					extra := 0
					if k < len(pad) {
						extra = pad[k]
					}
					ls[d] = fmt.Sprintf("%c%03d%d", 'a'+i, j, d) + strings.Repeat("x", 25+extra)
					k++
				}
				area[j] = op.AreaItem{Path: path(ls...), Subtree: true}
			}
			cs[i] = op.Cap{Action: act, Area: must(op.NewArea(area...))}
		}
		c := must(op.NewCaps(cs...))
		return call{author: "root", kind: op.KindGrant, sign: []string{subject}, body: func(b *op.Body) {
			b.Grant = op.Grant{Subject: n.pub(subject), Label: []byte(strings.ToLower(subject)), Caps: c,
				NodeLimit: 1, DeviceLimit: 1, FactLimit: 10, Term: term(6)}
		}}
	}
	length := func(items int, pad []int) int {
		_, enc, _ := n.encode(build(items, pad))
		return len(enc)
	}
	items := 1
	for items < lim.MaxList && length(items+1, nil) <= size {
		items++
	}
	pad := make([]int, len(acts)*items*lim.MaxPathDepth)
	for k := range pad {
		short := size - length(items, pad)
		if short == 0 {
			break
		}
		pad[k] = min(short, 33)
	}
	if got := length(items, pad); got != size {
		n.t.Fatalf("a Grant padded to %d bytes is %d", size, got)
	}
	return build(items, pad)
}

func TestOpSize(t *testing.T) {
	for _, c := range []struct {
		rules uint64
		size  int
		want  error
	}{
		{1, params.MaxOpBytes, nil},
		{1, params.MaxOpBytes + 1, nil},
		{1, 2 * params.MaxOpBytes, nil},
		{2, params.MaxOpBytes, nil},
		{2, params.MaxOpBytes + 1, ErrOpSize},
		{2, 2 * params.MaxOpBytes, ErrOpSize},
	} {
		t.Run(fmt.Sprintf("rules %d, %d bytes", c.rules, c.size), func(t *testing.T) {
			n := rulesNet(t, c.rules, 1000)
			n.strict = true
			if err := n.send(n.sizedGrant("S", c.size)); err != c.want {
				t.Fatalf("%v, want %v", err, c.want)
			}
		})
	}
}

func TestOpSizeUnknownRefused(t *testing.T) {
	n := rulesNet(t, 2, 1000)
	var e op.Envelope
	e.Op = op.Op{ChainID: testChain, NotAfter: n.now + day, Kind: op.KindUpgrade, Body: op.Body{Upgrade: op.Upgrade{Version: 3, At: n.now + day}}}
	if err := n.f.Apply(&e, n.now); err != ErrOpSize {
		t.Fatalf("an operation of unknown size under rules 2: %v", err)
	}
}

func TestOpSizeAfterAFailedDecode(t *testing.T) {
	for _, c := range []struct {
		rules uint64
		want  error
	}{{1, nil}, {2, ErrOpSize}} {
		t.Run(fmt.Sprint(c.rules), func(t *testing.T) {
			n := rulesNet(t, c.rules, 1000)
			_, enc, _ := n.encode(n.sizedGrant("S", 4096))
			lim := n.s.Control().Params.Limits
			var e op.Envelope
			if err := e.Decode(enc, &lim); err != nil {
				t.Fatal(err)
			}
			if err := e.Decode(append(enc, 0), &lim); err == nil {
				t.Fatal("a trailing byte decoded")
			}
			if err := n.f.Apply(&e, n.now); err != c.want {
				t.Fatalf("an envelope whose decoding failed: %v, want %v", err, c.want)
			}
		})
	}
}

func TestRules2AtT(t *testing.T) {
	n := rulesNet(t, 1, 2)
	n.eraWith("A", "a", 5, 100)
	T := n.now + 100
	n.ok2(upgrade("root", "", 2, T))
	got, err := n.allowN("A", "a", 3)
	if got != 2 || err != ErrDaily {
		t.Fatalf("before T: %d, then %v", got, err)
	}
	n.now = T - 1
	n.newBlock()
	if err := n.send(n.sizedGrant("S", params.MaxOpBytes+1)); err != nil {
		t.Fatalf("a large operation in the block before T: %v", err)
	}
	n.now = T
	n.newBlock()
	if err := n.send(n.sizedGrant("S2", params.MaxOpBytes+1)); err != ErrOpSize {
		t.Fatalf("a large operation in the block at T: %v", err)
	}
	got, err = n.allowN("A", "a", 6)
	if got != 5 || err != ErrDaily {
		t.Fatalf("at T: %d more, then %v; want 5 more under the budget of 2+5", got, err)
	}
}

func TestCheckerProbeAcrossT(t *testing.T) {
	n := rulesNet(t, 1, 2)
	n.eraWith("A", "a", 5, 100)
	T := n.now + 100
	n.ok2(upgrade("root", "", 2, T))
	n.now = T - 5
	n.newBlock()
	if got, err := n.allowN("A", "a", 2); got != 2 || err != nil {
		t.Fatalf("the daily limit before T: %d, %v", got, err)
	}
	n.s.Commit()
	_, tx, _ := n.encode(n.probeAllow("A", "a"))
	c := NewChecker(n.s, Ed25519P256{}, n.now)
	if err := c.Check(tx); err != ErrDaily {
		t.Fatalf("checked at the head before T: %v", err)
	}
	if _, err := c.CheckAt(tx, n.now, 10); err != nil {
		t.Fatalf("checked with a probe at or after T: %v", err)
	}
	errs := make([]error, 1)
	if err := c.Propose([][]byte{tx}, T-1, errs); err != nil || errs[0] != ErrDaily {
		t.Fatalf("a block before T: %v, %v", err, errs[0])
	}
	if err := c.Propose([][]byte{tx}, T, errs); err != nil || errs[0] != nil {
		t.Fatalf("a block at T: %v, %v", err, errs[0])
	}
}

func (n *net) probeAllow(author, era string) call {
	return call{author: author, era: era, kind: op.KindAssert, body: func(b *op.Body) {
		b.Assert = op.Assert{Fact: op.Fact{Kind: op.FactAllow, Source: op.Tag{Path: path("t1")}, Destination: op.Tag{Path: path("t1")},
			Ports: must(op.NewPortRanges(op.PortRange{Proto: op.ProtoTCP, Low: 22, High: 22})), Prefixes: must(op.NewPrefixes())}}
	}}
}

func TestDailyBudgetFitsTheDayCount(t *testing.T) {
	for _, c := range []struct {
		v           uint64
		daily, node uint32
		want        uint64
	}{
		{1, math.MaxUint32, math.MaxUint32, math.MaxUint32},
		{2, 1000, 5, 1005},
		{2, math.MaxUint32 - params.MaxDailyBonus, math.MaxUint32, math.MaxUint32},
		{2, math.MaxUint32 - params.MaxDailyBonus + 1, params.MaxDailyBonus, math.MaxUint32},
		{2, math.MaxUint32, 1, math.MaxUint32},
		{2, math.MaxUint32 - 3, 2, math.MaxUint32 - 1},
	} {
		if got := DailyBudget(c.v, c.daily, c.node); got != c.want {
			t.Errorf("rules %d, daily %d, node limit %d: %d, want %d", c.v, c.daily, c.node, got, c.want)
		}
	}
}

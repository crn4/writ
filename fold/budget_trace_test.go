package fold

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
)

const (
	budgetScale = params.MaxDailyBonus / 2
	budgetDaily = 3 * budgetScale
)

type budgetStep struct {
	Kind string `json:"kind"`
	Key  string `json:"key"`
	Era  string `json:"era"`
	Big  bool   `json:"big"`
}

type budgetState struct {
	Now  uint64          `json:"now"`
	Spec [][3]any        `json:"spec"`
	Next *budgetStep     `json:"next"`
	set  map[string]bool `json:"-"`
}

type budgetTrace struct {
	Name   string        `json:"name"`
	States []budgetState `json:"states"`
}

type budgetTraces struct {
	Source  string        `json:"source"`
	Mutants []string      `json:"mutants"`
	Traces  []budgetTrace `json:"traces"`
}

var budgetKeys = map[string]string{"top": "TOP", "sub": "SUB", "node": "dev"}

func budgetProbe(k, e string, big bool) string {
	return fmt.Sprintf("%s|%s|%v", k, e, big)
}

type budgetRig struct {
	*net
	base uint64
	caps op.Caps
	bigs int
}

func (r *budgetRig) at(model uint64) uint64 {
	return r.base + model/3*day + model%3*10
}

func newBudgetRig(t *testing.T) *budgetRig {
	n := newNetWith(t, 1, func(p *params.Params) { p.DailyOps = budgetDaily })
	n.toRules(1)
	r := &budgetRig{net: n, base: (n.now/day+1)*day + 1000}
	r.eraFrom("root", "", "TOP", "big", 3*budgetScale)
	r.eraFrom("root", "", "TOP", "small", 0)
	n.okErr(n.enroll("TOP", "big", "dev", "t1"))
	n.ok2(upgrade("root", "", 2, r.at(4)))
	var items []op.AreaItem
	for i := range 256 {
		ls := []string{"t1"}
		for d := range 7 {
			ls = append(ls, fmt.Sprintf("b%03d%d%s", i, d, strings.Repeat("z", 50)))
		}
		items = append(items, op.AreaItem{Path: path(ls...), Subtree: true})
	}
	area := must(op.NewArea(items...))
	r.caps = must(op.NewCaps(op.Cap{Action: op.ActEnroll, Area: area}, op.Cap{Action: op.ActRule, Area: area}))
	n.now = r.at(0)
	n.newBlock()
	return r
}

func (r *budgetRig) eraFrom(author, era, subject, name string, nodes uint32) {
	r.t.Helper()
	var label []byte
	if _, known := r.s.KeyByID(r.id(subject)); !known {
		label = []byte(strings.ToLower(subject))
	}
	err := r.send(call{author: author, era: era, kind: op.KindGrant, sign: []string{subject}, body: func(b *op.Body) {
		b.Grant = op.Grant{Subject: r.pub(subject), Label: label, Caps: caps("t1", adminActs...),
			NodeLimit: nodes, DeviceLimit: min(nodes, 64), FactLimit: 1 << 12, Term: term(9)}
	}})
	if err != nil {
		r.t.Fatalf("era %s for %s: %v", name, subject, err)
	}
	a, cnt := r.lastRef(author)
	r.eras[name] = op.EraRef{Author: a, Counter: cnt}
}

func (r *budgetRig) probeCall(k, e string, big bool) call {
	author := budgetKeys[k]
	if big {
		r.bigs++
		subject := fmt.Sprintf("BIG%d", r.bigs)
		return call{author: author, era: e, kind: op.KindGrant, sign: []string{subject}, body: func(b *op.Body) {
			b.Grant = op.Grant{Subject: r.pub(subject), Label: []byte(strings.ToLower(subject)), Caps: r.caps, FactLimit: 1, Term: term(8)}
		}}
	}
	if k == "node" {
		return call{author: author, era: e, kind: op.KindRetire, body: func(b *op.Body) { b.Retire = op.Retire{Node: r.facts["dev"]} }}
	}
	return call{author: author, era: e, kind: op.KindAssert, body: func(b *op.Body) {
		b.Assert = op.Assert{Fact: op.Fact{Kind: op.FactAllow, Source: op.Tag{Path: path("t1")}, Destination: op.Tag{Path: path("t1")},
			Ports: must(op.NewPortRanges(op.PortRange{Proto: op.ProtoTCP, Low: 22, High: 22})), Prefixes: must(op.NewPrefixes())}}
	}}
}

func (r *budgetRig) admits(k, e string, big bool) (bool, int) {
	_, enc, _ := r.encode(r.probeCall(k, e, big))
	var env op.Envelope
	lim := r.s.Control().Params.Limits
	if env.Decode(enc, &lim) != nil {
		return false, len(enc)
	}
	m := r.s.Mark()
	err := r.f.Apply(&env, r.now)
	r.s.Rollback(m)
	return err == nil, len(enc)
}

func (r *budgetRig) spend(name string, count int) {
	kid, ok := r.s.KeyByID(r.id(name))
	if !ok {
		r.t.Fatalf("no key %s", name)
	}
	for range count {
		r.s.Touch(kid, r.s.LastCounter(kid)+1, r.now, true)
	}
	r.counters[name] = r.s.LastCounter(kid)
}

func (r *budgetRig) check(name string, i int, st *budgetState) {
	r.t.Helper()
	for k := range budgetKeys {
		for _, e := range []string{"big", "small", "sub", ""} {
			for _, big := range []bool{false, true} {
				got, size := r.admits(k, e, big)
				if big && size <= params.MaxOpBytes {
					r.t.Fatalf("a large probe of %d bytes", size)
				}
				if want := st.set[budgetProbe(k, e, big)]; got != want {
					r.t.Fatalf("%s, state %d (model time %d): %s in era %q, large %v: admitted %v, the model says %v", name, i, st.Now, k, e, big, got, want)
				}
			}
		}
	}
}

func TestBudgetTraces(t *testing.T) {
	raw, err := os.ReadFile("testdata/budget_traces.json")
	if err != nil {
		t.Fatal(err)
	}
	var all budgetTraces
	if err := json.Unmarshal(raw, &all); err != nil {
		t.Fatal(err)
	}
	traces := all.Traces
	names := map[string]bool{}
	for _, tr := range traces {
		names[tr.Name] = true
	}
	clean := 0
	for i := 0; names[fmt.Sprintf("clean_%d", i)]; i++ {
		clean++
	}
	if clean < 16 || len(all.Mutants) < 8 {
		t.Fatalf("%d clean traces, %d mutants", clean, len(all.Mutants))
	}
	for _, m := range all.Mutants {
		if !names[m] {
			t.Fatalf("no trace of the mutant %s", m)
		}
	}
	states := 0
	for _, tr := range traces {
		t.Run(tr.Name, func(t *testing.T) {
			r := newBudgetRig(t)
			for i := range tr.States {
				st := &tr.States[i]
				st.set = map[string]bool{}
				for _, s := range st.Spec {
					st.set[budgetProbe(s[0].(string), s[1].(string), s[2].(bool))] = true
				}
				r.now = r.at(st.Now)
				r.newBlock()
				r.check(tr.Name, i, st)
				states++
				nx := st.Next
				if nx == nil {
					return
				}
				switch nx.Kind {
				case "tick":
				case "act":
					if !st.set[budgetProbe(nx.Key, nx.Era, nx.Big)] {
						t.Fatalf("state %d: the next step is an operation the rules refuse", i)
					}
					r.spend(budgetKeys[nx.Key], budgetScale)
				case "grant":
					if !st.set[budgetProbe("top", "big", false)] {
						t.Fatalf("state %d: the next step is a Grant the rules refuse", i)
					}
					r.eraFrom("TOP", "big", "SUB", "sub", budgetScale)
					r.spend("TOP", budgetScale-1)
				case "revoke":
					r.okErr(r.revokeEra("TOP", "big", "sub"))
				default:
					t.Fatalf("step %q", nx.Kind)
				}
			}
		})
	}
	if states < 250 {
		t.Fatalf("%d states checked", states)
	}
	t.Logf("%d traces (%d clean, %d mutants), %d states checked", len(traces), clean, len(all.Mutants), states)
}

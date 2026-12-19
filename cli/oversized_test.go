package cli

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/crn4/writ/draft"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
)

func TestOversized(t *testing.T) {
	for _, c := range []struct {
		n     int
		kind  op.Kind
		over  bool
		split bool
	}{
		{params.MaxOpBytes, op.KindGrant, false, false},
		{params.MaxOpBytes + 1, op.KindGrant, true, true},
		{params.MaxOpBytes + 1, op.KindEnroll, true, false},
		{2 * params.MaxOpBytes, op.KindPool, true, false},
	} {
		t.Run(fmt.Sprint(c.n, c.kind), func(t *testing.T) {
			err := oversized(c.n, c.kind)
			if (err != nil) != c.over || err != nil && (!errors.Is(err, ErrValue) || !strings.Contains(err.Error(), fmt.Sprintf("would be %d bytes, over the %d", c.n, params.MaxOpBytes)) ||
				strings.Contains(err.Error(), "split the caps") != c.split) {
				t.Fatalf("%v, over %v", err, c.over)
			}
		})
	}
}

func hugeCaps() string {
	lim := params.Default().Limits
	var acts []string
	for i, act := range []string{"grant", "enroll", "rule"} {
		items := make([]string, lim.MaxList)
		for j := range items {
			ls := make([]string, lim.MaxPathDepth)
			for d := range ls {
				ls[d] = fmt.Sprintf("%c%03d%d", 'a'+i, j, d) + strings.Repeat("x", 25)
			}
			items[j] = strings.Join(ls, "/") + "/*"
		}
		acts = append(acts, act+":"+strings.Join(items, "|"))
	}
	return strings.Join(acts, ",")
}

func TestQueueRefusesAnOversizedDraft(t *testing.T) {
	s := newShell(t, "a")
	out, err := s.exec("op grant -as root -subject a -label a -caps " + hugeCaps() + " -limit 1 -term 1d")
	if !errors.Is(err, ErrValue) || !strings.Contains(fmt.Sprint(err), "the anchors take; split the caps") || strings.Contains(out, "queued") {
		t.Fatalf("an oversized Grant: %v\n%s", err, out)
	}
	if q := s.run("queue"); strings.Contains(q, "root:") {
		t.Fatalf("an oversized Grant was queued:\n%s", q)
	}
	s.op(grantCmd, "root-key", "a")
	if q := s.run("queue"); !strings.Contains(q, "root:1") {
		t.Fatalf("a Grant within the ceiling was not queued:\n%s", q)
	}
}

func TestSubmitHoldsAnOversizedDraft(t *testing.T) {
	s := newShell(t, "a")
	f := s.asChain(t, chainJSON(nowhere, nowhere+"2"))
	a := commits
	srv := rpcServerAs(t, s, "anchor", f, &a)
	writeChain(t, s, chainJSON(nowhere, srv.URL))
	l := s.ledger()
	st := l.State()
	pub, err := s.e.public("a")
	if err != nil {
		t.Fatal(err)
	}
	c, err := parseCaps(hugeCaps())
	if err != nil {
		t.Fatal(err)
	}
	o := op.Op{ChainID: st.ChainID(), Counter: 1, NotAfter: l.Time() + st.Params().NotAfterWindow/2, Kind: op.KindGrant}
	o.Body.Grant = op.Grant{Subject: pub, Label: []byte("a"), Caps: c, NodeLimit: 1, DeviceLimit: 1, FactLimit: 10, Term: l.Time() + params.Day}
	lim := st.Params().Limits
	d, err := draft.New(&o, op.KeyID{}, &lim)
	if err != nil {
		t.Fatal(err)
	}
	name, err := s.e.queue().Put(d, 0)
	if err != nil {
		t.Fatal(err)
	}
	ref := "root:" + name
	s.run("sign " + ref + " -key root-key")
	s.run("sign " + ref + " -key a")
	out := s.run("chain submit")
	if !strings.Contains(out, ref+" not sent: the operation would be ") || !strings.Contains(out, "split the caps") {
		t.Fatalf("submit of an oversized Grant:\n%s", out)
	}
	f.mu.Lock()
	sent := len(f.seen)
	f.mu.Unlock()
	if sent != 0 {
		t.Fatalf("%d transactions sent", sent)
	}
	if q := s.run("queue"); !strings.Contains(q, ref) {
		t.Fatalf("the held Grant left the queue:\n%s", q)
	}
}

func TestDailyBudgetHint(t *testing.T) {
	for _, c := range []struct {
		rules uint64
		limit int
		want  string
	}{
		{1, 5, ""},
		{2, 5, "at most 1005 operations a day: 1000, and 5 for the era's node limit of 5"},
		{2, 20000, "at most 11000 operations a day: 1000, and 10000 for the era's node limit of 20000"},
	} {
		t.Run(fmt.Sprint(c.rules, c.limit), func(t *testing.T) {
			s := newShell(t, "a")
			s.grant("root", "", "a", "grant:t1", c.limit, "1d")
			s.block("dev block")
			l := s.devToRules(c.rules)
			e, ok := l.State().EraByRef(op.EraRef{Author: op.KeyID{}, Counter: 1})
			if !ok {
				t.Fatal("no era")
			}
			o := op.Op{HasEra: true, Era: op.EraRef{Author: op.KeyID{}, Counter: 1}}
			var out strings.Builder
			s.e.Out = &out
			s.e.dailyBudget(l, &o)
			if got := out.String(); c.want == "" && got != "" || !strings.Contains(got, c.want) {
				t.Fatalf("era %d: %q, want %q", e, got, c.want)
			}
		})
	}
}

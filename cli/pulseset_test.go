package cli

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync/atomic"
	"testing"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
)

func TestPulseClimbedThroughAnAnchorRemoval(t *testing.T) {
	names := []string{"a0", "a1", "a2"}
	fatal := errors.New("the state differs from the verified chain")
	for _, tc := range []struct {
		name    string
		remove  bool
		height  uint64
		err     error
		climbed error
		want    bool
		follows int
	}{
		{name: "the climb applies the removal", remove: true, want: true, follows: 1},
		{name: "the climb applies no removal", err: ErrNoPulse},
		{name: "the climb fails for good", remove: true, climbed: fatal, err: fatal, follows: 1},
		{name: "the climb does not reach the anchors", remove: true, climbed: fmt.Errorf("%w: down", ErrUnreachable), err: ErrNoPulse, follows: -1},
		{name: "a height past any chain is not climbed to", remove: true, height: maxPulseHeight + 1, err: ErrNoPulse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newShell(t, names...)
			if err := os.RemoveAll(s.e.Config.Dev()); err != nil {
				t.Fatal(err)
			}
			s.run(fmt.Sprintf("dev init -root root-key -anchor a0,a1,a2 -time %d", genesisTime))
			p := newPulser(t, s, names)
			f := s.asChain(t, chainJSON(nowhere))
			l := s.ledger()
			if err := l.ApplyAt(1, nil, genesisTime+1); err != nil {
				t.Fatal(err)
			}
			up := op.Op{NotAfter: l.Time() + params.Day, Kind: op.KindUpgrade, Body: op.Body{Upgrade: op.Upgrade{Version: 1, At: l.Time() + 20}}}
			for _, txs := range [][][]byte{{rootEnvelope(t, s, l, &up)}, nil} {
				if errs, err := l.Block(txs, l.Time()+15); err != nil || len(errs) > 0 && errs[0] != nil {
					t.Fatalf("Upgrade to rules 1: %v %v", err, errs)
				}
			}
			if v := l.State().Version(l.Time()); v != 1 {
				t.Fatalf("rules %d", v)
			}
			removed := l.State().Control().Anchors[2].Validator
			if tc.remove {
				rm, err := op.NewValidators(removed)
				if err != nil {
					t.Fatal(err)
				}
				o := op.Op{NotAfter: l.Time() + params.Day, Kind: op.KindAnchorSet, Body: op.Body{AnchorSet: op.AnchorSet{Remove: rm}}}
				f.pending = [][]byte{rootEnvelope(t, s, l, &o)}
			}
			f.blank = 3
			top := l.Height() + 4
			at := top
			if tc.height > 0 {
				at = tc.height
			}
			h := p.pulse(at, 0, 1)
			var asked atomic.Int32
			var urls []string
			for i := range 2 {
				urls = append(urls, p.serve(i, served{pulse: h, asked: &asked}))
			}
			rpc, err := json.Marshal(urls)
			if err != nil {
				t.Fatal(err)
			}
			writeChain(t, s, fmt.Sprintf(`{"rpc": %s, "trust_period_seconds": 600, "timeout_seconds": 2, "max_lag_seconds": 60, "poll_ms": 10, "anchor_timeout_ms": 700}`, rpc))
			c, err := s.e.chainConfig()
			if err != nil {
				t.Fatal(err)
			}
			f.err, f.links, f.need, f.roots = tc.climbed, nil, 0, 0
			got, err := s.e.pulseNow(l, &c)
			follows := len(f.links) - f.roots
			if tc.follows > 0 && follows != tc.follows || tc.follows < 0 && follows < 2 {
				t.Fatalf("the follower was called %d times, want %d (-1: more than once)", follows, tc.follows)
			}
			want := uint64(0)
			if tc.want {
				want = pulseAt
			}
			if !errors.Is(err, tc.err) || got != want {
				t.Fatalf("pulse %d, %v; want %d, %v", got, err, want, tc.err)
			}
			if n := asked.Load(); tc.want && n != 2 {
				t.Fatalf("the anchors were asked %d times, want once each", n)
			}
			if tc.height > 0 {
				if len(f.links) > 0 {
					t.Fatalf("climbed to %d", f.need)
				}
				return
			}
			if f.need != top {
				t.Fatalf("climbed to %d, want %d", f.need, top)
			}
			if tc.climbed == nil && tc.remove {
				if l.Height() != top || len(l.State().Control().Anchors) != 2 {
					t.Fatalf("the climb left height %d and %d anchors", l.Height(), len(l.State().Control().Anchors))
				}
				for _, a := range l.State().Control().Anchors {
					if a.Validator == removed {
						t.Fatalf("anchor %s still in the set", hex.EncodeToString(removed[:]))
					}
				}
			}
		})
	}
}

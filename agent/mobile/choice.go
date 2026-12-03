package mobile

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/crn4/writ/access"
	"github.com/crn4/writ/agent/routes"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/state"
)

const (
	GatewaysFile    = "gateways.json"
	maxGatewaysFile = 1 << 16
)

var (
	ErrGateways = errors.New("mobile: invalid gateway file")
	ErrTooMany  = errors.New("mobile: the chosen gateways offer more prefixes than routes_max; none are used")
)

type chosenFile struct {
	gateways []op.KeyID
	gen      uint64
}

type offer struct {
	gateway  op.KeyID
	prefixes []op.Prefix
}

type expansion struct {
	on   []offer
	list []dataplane.Choice
	err  error
	gen  uint64
}

type choices struct {
	path    string
	network params.ULA
	max     int
	l       *ledger.Ledger
	self    op.KeyID
	mu      sync.Mutex
	file    atomic.Pointer[chosenFile]
	failed  atomic.Pointer[string]
	out     atomic.Pointer[expansion]
	table   uint64
	read    uint64
	seen    bool
}

func newChoices(path string, network params.ULA, max int, l *ledger.Ledger, self op.KeyID) *choices {
	c := &choices{path: path, network: network, max: max, l: l, self: self}
	c.file.Store(&chosenFile{})
	c.out.Store(&expansion{})
	return c
}

func (c *choices) Choice() ([]dataplane.Choice, uint64) {
	f, t := c.file.Load(), c.l.Chain().Table()
	if !c.seen || t.Generation() != c.table || f.gen != c.read {
		c.seen, c.table, c.read = true, t.Generation(), f.gen
		e := expand(c.l.State(), t, c.network, c.self, f.gateways, c.max)
		e.gen = c.out.Load().gen + 1
		c.out.Store(e)
	}
	e := c.out.Load()
	return e.list, e.gen
}

func (c *choices) chosen() bool { return len(c.file.Load().gateways) > 0 || c.failed.Load() != nil }

func (c *choices) current() (*expansion, []op.KeyID) {
	return c.out.Load(), c.file.Load().gateways
}

func (c *choices) load() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	list, err := readChoice(c.path, c.max)
	if err != nil {
		msg := err.Error()
		c.failed.Store(&msg)
		return err
	}
	c.failed.Store(nil)
	if old := c.file.Load(); !slices.Equal(list, old.gateways) {
		c.file.Store(&chosenFile{gateways: list, gen: old.gen + 1})
	}
	return nil
}

func (c *choices) failure() string {
	if f := c.failed.Load(); f != nil {
		return *f
	}
	return ""
}

type gatewayFile struct {
	Gateways []string `json:"gateways"`
}

func readChoice(path string, max int) ([]op.KeyID, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxGatewaysFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxGatewaysFile {
		return nil, ErrGateways
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	var gf gatewayFile
	if err := d.Decode(&gf); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrGateways, err)
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, ErrGateways
	}
	var list []op.KeyID
	for _, s := range gf.Gateways {
		id, err := routes.ParseGateway(s)
		if err != nil || id == (op.KeyID{}) {
			return nil, ErrGateways
		}
		list = append(list, id)
	}
	slices.SortFunc(list, func(a, b op.KeyID) int { return bytes.Compare(a[:], b[:]) })
	if list = slices.Compact(list); len(list) > max {
		return nil, ErrGateways
	}
	return list, nil
}

func nodeOf(s *state.State, id op.KeyID) (state.FID, bool) {
	kid, ok := s.KeyByID(id)
	if !ok || s.Key(kid).Role != state.RoleNode {
		return 0, false
	}
	return state.FID(s.Key(kid).Owner), true
}

func ownGateway(s *state.State, self, gw op.KeyID) (state.FID, bool) {
	me, ok := nodeOf(s, self)
	if !ok {
		return 0, false
	}
	g, ok := nodeOf(s, gw)
	if !ok || g == me {
		return 0, false
	}
	a, b := s.Node(me), s.Node(g)
	return g, a.Personal && b.Personal && a.Subject == b.Subject
}

func offered(s *state.State, t *access.Table, ula params.ULA, self, gw op.KeyID) []op.Prefix {
	f, ok := ownGateway(s, self, gw)
	if !ok {
		return nil
	}
	var out []op.Prefix
	for _, r := range t.Routes(f) {
		if r.Size == 4 && dataplane.CheckChoice(ula, []dataplane.Choice{{Gateway: gw, Prefix: r}}, 1) == nil {
			out = append(out, r)
		}
	}
	return widest(out)
}

func widest(ps []op.Prefix) []op.Prefix {
	slices.SortFunc(ps, func(a, b op.Prefix) int {
		if c := bytes.Compare(a.Addr[:], b.Addr[:]); c != 0 {
			return c
		}
		return int(a.Bits) - int(b.Bits)
	})
	kept := ps[:0]
	for _, p := range ps {
		if n := len(kept); n > 0 {
			if _, ok := access.Overlap(&kept[n-1], &p); ok {
				continue
			}
		}
		kept = append(kept, p)
	}
	return kept
}

func expand(s *state.State, t *access.Table, ula params.ULA, self op.KeyID, gws []op.KeyID, max int) *expansion {
	on := make([]offer, len(gws))
	for i, g := range gws {
		on[i] = offer{gateway: g, prefixes: offered(s, t, ula, self, g)}
	}
	return merge(ula, on, max)
}

func merge(ula params.ULA, on []offer, max int) *expansion {
	e := &expansion{on: on}
	for i := range on {
		for _, p := range on[i].prefixes {
			if _, ok := clash(on, i, &p); !ok {
				e.list = append(e.list, dataplane.Choice{Gateway: on[i].gateway, Prefix: p})
			}
		}
	}
	if len(e.list) > max {
		e.list, e.err = nil, ErrTooMany
	} else if err := dataplane.CheckChoice(ula, e.list, max); err != nil {
		e.list, e.err = nil, err
	}
	return e
}

func clash(on []offer, i int, p *op.Prefix) (dataplane.Choice, bool) {
	for j := range on {
		if j == i {
			continue
		}
		for _, q := range on[j].prefixes {
			if _, ok := access.Overlap(p, &q); ok {
				return dataplane.Choice{Gateway: on[j].gateway, Prefix: q}, true
			}
		}
	}
	return dataplane.Choice{}, false
}

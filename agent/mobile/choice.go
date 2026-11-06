package mobile

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/crn4/writ/agent/routes"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/params"
)

const (
	RoutesFile    = "routes.json"
	maxRoutesFile = 1 << 20
)

var ErrRoutes = errors.New("mobile: only IPv4 prefixes can be chosen through a gateway")

type chosen struct {
	list []dataplane.Choice
	gen  uint64
}

type choices struct {
	path    string
	network params.ULA
	max     int
	mu      sync.Mutex
	cur     atomic.Pointer[chosen]
	failed  atomic.Pointer[string]
}

func newChoices(path string, network params.ULA, max int) *choices {
	c := &choices{path: path, network: network, max: max}
	c.cur.Store(&chosen{})
	return c
}

func (c *choices) Choice() ([]dataplane.Choice, uint64) {
	v := c.cur.Load()
	return v.list, v.gen
}

func (c *choices) load() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	list, err := readChoice(c.path, c.network, c.max)
	if err != nil {
		msg := err.Error()
		c.failed.Store(&msg)
		return err
	}
	c.failed.Store(nil)
	if old := c.cur.Load(); !slices.Equal(list, old.list) {
		c.cur.Store(&chosen{list: list, gen: old.gen + 1})
	}
	return nil
}

func (c *choices) failure() string {
	if f := c.failed.Load(); f != nil {
		return *f
	}
	return ""
}

func readChoice(path string, network params.ULA, max int) ([]dataplane.Choice, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxRoutesFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxRoutesFile {
		return nil, routes.ErrFile
	}
	list, err := routes.Parse(b, network, max)
	if err != nil {
		return nil, err
	}
	for i := range list {
		if list[i].Prefix.Size != 4 {
			return nil, ErrRoutes
		}
	}
	return list, nil
}

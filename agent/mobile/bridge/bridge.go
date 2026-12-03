package bridge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/crn4/writ/agent/follow"
	"github.com/crn4/writ/agent/mobile"
	"github.com/crn4/writ/bundle"
	"github.com/crn4/writ/invite"
)

var errRunning = errors.New("writ: the tunnel core is already running")

var (
	mu      sync.Mutex
	core    *mobile.Core
	system  []string
	started = make(chan struct{})
)

const maxWait = time.Minute

var errJoining = errors.New("writ: a join is already in progress")
var errNoJoin = errors.New("writ: no join is waiting for the owner's code")

type joinCodes struct {
	Device string `json:"device"`
	Host   string `json:"host"`
}

type joinState struct {
	cancel     context.CancelFunc
	j          *mobile.Joining
	confirming bool
}

var (
	joinMu  sync.Mutex
	joining *joinState
)

func JoinStart(dir, ticket string, keys []byte, name string, platform invite.Platform) ([]byte, error) {
	joinMu.Lock()
	if joining != nil {
		joinMu.Unlock()
		return nil, errJoining
	}
	ctx, cancel := context.WithCancel(context.Background())
	st := &joinState{cancel: cancel}
	joining = st
	joinMu.Unlock()
	j, code, err := mobile.JoinStart(ctx, dir, ticket, keys, name, platform)
	joinMu.Lock()
	defer joinMu.Unlock()
	if err == nil && joining != st {
		j.Cancel()
		err = context.Canceled
	}
	if err != nil {
		if joining == st {
			joining = nil
		}
		cancel()
		return nil, err
	}
	st.j = j
	return json.Marshal(joinCodes{Device: code, Host: j.HostCode()})
}

func JoinConfirm(code string) ([]byte, error) {
	joinMu.Lock()
	st := joining
	if st == nil || st.j == nil || st.confirming {
		joinMu.Unlock()
		return nil, errNoJoin
	}
	st.confirming = true
	j := st.j
	joinMu.Unlock()
	res, err := j.Confirm(code)
	joinMu.Lock()
	if joining == st {
		joining = nil
	}
	joinMu.Unlock()
	st.cancel()
	if err != nil {
		return nil, err
	}
	return json.Marshal(res)
}

func JoinCancel() {
	joinMu.Lock()
	st := joining
	joining = nil
	joinMu.Unlock()
	if st == nil {
		return
	}
	st.cancel()
	if st.j != nil {
		st.j.Cancel()
	}
}

func Keys() ([]byte, error) { return mobile.Generate() }

func Inspect(bundle, keys []byte) ([]byte, error) {
	info, err := mobile.Inspect(bundle, keys)
	if err != nil {
		return nil, err
	}
	return json.Marshal(info)
}

func Start(dir string, bundle, keys []byte, open mobile.OpenTUN) error {
	return Coded(start(dir, bundle, keys, open))
}

func start(dir string, bundle, keys []byte, open mobile.OpenTUN) error {
	mu.Lock()
	defer mu.Unlock()
	if core != nil {
		return errRunning
	}
	c, err := mobile.Start(dir, bundle, keys, open)
	if err != nil {
		return err
	}
	c.SetSystemDNS(system)
	core = c
	close(started)
	started = make(chan struct{})
	return nil
}

func Reset(dir string) error {
	mu.Lock()
	defer mu.Unlock()
	if core != nil {
		return errRunning
	}
	return mobile.Reset(dir)
}

func Stop() {
	mu.Lock()
	defer mu.Unlock()
	if core != nil {
		core.Stop()
		core = nil
	}
}

func Wake() {
	mu.Lock()
	defer mu.Unlock()
	if core != nil {
		core.Wake()
	}
}

func PathChanged() {
	mu.Lock()
	defer mu.Unlock()
	if core != nil {
		core.PathChanged()
	}
}

func WaitChange(after uint64, d time.Duration) uint64 {
	d = min(d, maxWait)
	mu.Lock()
	c, next := core, started
	mu.Unlock()
	if c != nil {
		return c.WaitChange(after, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-next:
		return ^after
	case <-t.C:
		return after
	}
}

func SystemDNS(list []string) {
	mu.Lock()
	defer mu.Unlock()
	system = append([]string(nil), list...)
	if core != nil {
		core.SetSystemDNS(system)
	}
}

func Reload() error {
	mu.Lock()
	defer mu.Unlock()
	if core == nil {
		return nil
	}
	return core.Reload()
}

func Status() ([]byte, error) {
	mu.Lock()
	c := core
	mu.Unlock()
	if c == nil {
		heap, total, goroutines := mobile.Memory()
		return json.Marshal(mobile.Status{Standing: "stopped", Heap: heap, Memory: total, Goroutines: goroutines})
	}
	return json.Marshal(c.Status())
}

func Coded(err error) error {
	if err == nil {
		return nil
	}
	code := follow.Code(err)
	if errors.Is(err, bundle.ErrInvalid) {
		code = "package"
	}
	return fmt.Errorf("[%s] %w", code, err)
}

package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"sync"

	"github.com/crn4/writ/agent/mobile"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"
)

var (
	errInput   = errors.New("writ: an argument is missing or too long")
	errRunning = errors.New("writ: the tunnel core is already running")
	errNoTUN   = errors.New("writ: no utun descriptor found")
)

var (
	mu   sync.Mutex
	core *mobile.Core
)

var errJoining = errors.New("writ: a join is already in progress")
var errNoJoin = errors.New("writ: no join is waiting for the owner's code")

type joinState struct {
	cancel     context.CancelFunc
	j          *mobile.Joining
	confirming bool
}

var (
	joinMu  sync.Mutex
	joining *joinState
)

func joinStart(dir, ticket string, keys []byte, name string) ([]byte, error) {
	joinMu.Lock()
	if joining != nil {
		joinMu.Unlock()
		return nil, errJoining
	}
	ctx, cancel := context.WithCancel(context.Background())
	st := &joinState{cancel: cancel}
	joining = st
	joinMu.Unlock()
	j, code, err := mobile.JoinStart(ctx, dir, ticket, keys, name)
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
	return []byte(code), nil
}

func joinConfirm(code string) ([]byte, error) {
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

func joinCancel() {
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

func generate() ([]byte, error) { return mobile.Generate() }

func public(keys []byte) ([]byte, error) {
	p, err := mobile.PublicKeys(keys)
	if err != nil {
		return nil, err
	}
	return json.Marshal(p)
}

func inspect(bundle, keys []byte) ([]byte, error) {
	info, err := mobile.Inspect(bundle, keys)
	if err != nil {
		return nil, err
	}
	return json.Marshal(info)
}

func describe(bundle, draft []byte) ([]byte, error) {
	s, err := mobile.Describe(bundle, draft)
	return []byte(s), err
}

func sign(bundle, keys, draft []byte) ([]byte, error) { return mobile.Sign(bundle, keys, draft) }

func startFD(dir string, bundle, keys []byte, fd int) error {
	return start(dir, bundle, keys, func(int) (tun.Device, error) { return openFD(fd) })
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
	core = c
	return nil
}

func openFD(fd int) (tun.Device, error) {
	if fd < 0 {
		var ok bool
		if fd, ok = findUTUN(); !ok {
			return nil, errNoTUN
		}
	}
	own, err := unix.Dup(fd)
	if err != nil {
		return nil, err
	}
	if err := unix.SetNonblock(own, true); err != nil {
		unix.Close(own)
		return nil, err
	}
	return tun.CreateTUNFromFile(os.NewFile(uintptr(own), "/dev/tun"), 0)
}

func reset(dir string) error {
	mu.Lock()
	defer mu.Unlock()
	if core != nil {
		return errRunning
	}
	return mobile.Reset(dir)
}

func stop() {
	mu.Lock()
	defer mu.Unlock()
	if core != nil {
		core.Stop()
		core = nil
	}
}

func wake() {
	mu.Lock()
	defer mu.Unlock()
	if core != nil {
		core.Wake()
	}
}

func pathChanged() {
	mu.Lock()
	defer mu.Unlock()
	if core != nil {
		core.PathChanged()
	}
}

func reload() error {
	mu.Lock()
	defer mu.Unlock()
	if core == nil {
		return nil
	}
	return core.Reload()
}

func status() ([]byte, error) {
	mu.Lock()
	c := core
	mu.Unlock()
	if c == nil {
		heap, total, goroutines := mobile.Memory()
		return json.Marshal(mobile.Status{Standing: "stopped", Heap: heap, Memory: total, Goroutines: goroutines})
	}
	return json.Marshal(c.Status())
}

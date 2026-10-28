//go:build unix

package forwarding

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/crn4/writ/agent/nft"
	"golang.org/x/sys/unix"
)

type sysctl struct {
	Path   string `json:"path"`
	Before string `json:"before"`
	Wrote  string `json:"wrote"`
	Kernel string `json:"kernel,omitempty"`
}

var ErrMark = errors.New("forwarding: the bridge mark must be one bit")

type Installed struct {
	apply  func(*nft.Batch) error
	put    func(path, value string) error
	root   string
	state  string
	set    []sysctl
	saved  []sysctl
	bridge bool
}

func newInstalled(state, root string, apply func(*nft.Batch) error) *Installed {
	return &Installed{apply: apply, put: func(p, v string) error { return os.WriteFile(p, []byte(v), 0) }, root: root, state: state}
}

func (in *Installed) path(p string) string { return filepath.Join(in.root, p) }

func (in *Installed) perInterface(pattern string, skip ...string) []string {
	all, _ := filepath.Glob(in.path(pattern))
	var out []string
	for _, p := range all {
		if !slices.ContainsFunc(skip, func(s string) bool { return strings.Contains(p, "/"+s+"/") }) {
			out = append(out, p)
		}
	}
	return out
}

func (in *Installed) collateral(trigger string, paths ...string) []sysctl {
	var out []sysctl
	for _, p := range paths {
		out = append(out, sysctl{Path: p, Kernel: trigger})
	}
	return out
}

func (in *Installed) planned() []sysctl {
	v4 := in.path("net/ipv4/ip_forward")
	writes := []sysctl{{Path: in.path("net/ipv4/conf/all/accept_source_route"), Wrote: "0"}}
	writes = append(writes, in.collateral(v4, append([]string{in.path("net/ipv4/conf/all/accept_redirects"), in.path("net/ipv4/conf/default/forwarding")},
		in.perInterface("net/ipv4/conf/*/forwarding", "all", "default")...)...)...)
	writes = append(writes, sysctl{Path: v4, Wrote: "1"})
	if _, err := os.Stat(in.path("net/ipv6")); errors.Is(err, os.ErrNotExist) {
		return writes
	}
	var first []sysctl
	for _, ra := range in.perInterface("net/ipv6/conf/*/accept_ra", "all", "default") {
		if v, err := read(ra); err == nil && v == "1" || in.savedAt(ra) >= 0 {
			first = append(first, sysctl{Path: ra, Wrote: "2"})
		}
	}
	v6 := in.path("net/ipv6/conf/all/forwarding")
	first = append(first, in.collateral(v6, append([]string{in.path("net/ipv6/conf/default/forwarding")},
		in.perInterface("net/ipv6/conf/*/forwarding", "all", "default")...)...)...)
	return append(append(first, sysctl{Path: v6, Wrote: "1"}), writes...)
}

func (in *Installed) savedAt(path string) int {
	for i := range in.saved {
		if in.saved[i].Path == path {
			return i
		}
	}
	return -1
}

func gone(err error) bool { return errors.Is(err, os.ErrNotExist) }

func (in *Installed) install(cfg *Config) error {
	if cfg.Mark == 0 || cfg.Mark&(cfg.Mark-1) != 0 {
		return ErrMark
	}
	if err := in.load(); err != nil {
		return err
	}
	var writes []sysctl
	for _, w := range in.planned() {
		if w.Kernel != "" && in.savedAt(w.Kernel) >= 0 && in.savedAt(w.Path) < 0 {
			continue
		}
		if j := in.savedAt(w.Path); j >= 0 {
			w.Before = in.saved[j].Before
		} else if before, err := read(w.Path); err == nil {
			w.Before = before
		} else if gone(err) && (w.Kernel != "" || strings.Contains(w.Path, "/conf/") && !strings.Contains(w.Path, "/conf/all/")) {
			continue
		} else {
			return err
		}
		writes = append(writes, w)
	}
	c := *cfg
	for _, w := range writes {
		switch w.Path {
		case in.path("net/ipv4/ip_forward"):
			c.Isolate4 = w.Before == "0"
		case in.path("net/ipv6/conf/all/forwarding"):
			c.Isolate6 = w.Before == "0"
		}
	}
	in.bridge = c.Isolate4 || c.Isolate6
	if !in.bridge {
		in.apply(BridgeRemoval(1))
	}
	if err := in.apply(Batch(&c, 1)); err != nil {
		return err
	}
	in.set = writes
	for _, w := range in.saved {
		if !slices.ContainsFunc(writes, func(x sysctl) bool { return x.Path == w.Path }) {
			in.set = append([]sysctl{w}, in.set...)
		}
	}
	if err := in.save(); err != nil {
		in.set = nil
		return err
	}
	for _, w := range writes {
		if w.Kernel != "" {
			continue
		}
		now, err := read(w.Path)
		if err == nil && now == w.Wrote {
			continue
		}
		if err = in.put(w.Path, w.Wrote); err != nil && !(gone(err) && strings.Contains(w.Path, "/accept_ra")) {
			in.Remove()
			return err
		}
	}
	return nil
}

func read(path string) (string, error) {
	b, err := os.ReadFile(path)
	return strings.TrimSpace(string(b)), err
}

func (in *Installed) load() error {
	fd, err := unix.Open(in.state, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), in.state)
	defer f.Close()
	var prev []sysctl
	if err := json.NewDecoder(f).Decode(&prev); err != nil {
		return err
	}
	for _, w := range prev {
		if strings.HasPrefix(w.Path, filepath.Join(in.root, "net")+"/") && !strings.Contains(w.Path, "..") && in.savedAt(w.Path) < 0 {
			in.saved = append(in.saved, w)
		}
	}
	return nil
}

func (in *Installed) save() error {
	b, err := json.Marshal(in.set)
	if err != nil {
		return err
	}
	tmp := in.state + ".tmp"
	fd, err := unix.Open(tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_TRUNC|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), tmp)
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, in.state)
	}
	return err
}

func (in *Installed) Remove() error {
	var errs []error
	restored := map[string]bool{}
	for i := len(in.set) - 1; i >= 0; i-- {
		w := in.set[i]
		if w.Kernel != "" {
			if restored[w.Kernel] {
				if err := in.put(w.Path, w.Before); err != nil && !gone(err) {
					errs = append(errs, err)
				}
			}
			continue
		}
		now, err := read(w.Path)
		if gone(err) {
			continue
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if now == w.Wrote && w.Before != w.Wrote {
			if err := in.put(w.Path, w.Before); err != nil {
				errs = append(errs, err)
				continue
			}
			restored[w.Path] = true
		}
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	if err := in.apply(Removal(1, in.bridge)); err != nil {
		return err
	}
	in.set = nil
	if err := os.Remove(in.state); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

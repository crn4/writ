//go:build linux || darwin

package main

import (
	"crypto/rand"
	"errors"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/keys"
	"github.com/crn4/writ/delegation"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

func TestMemberFilesBelongToTheUser(t *testing.T) {
	me := uint32(os.Getuid())
	for _, c := range []struct {
		name  string
		uid   uint32
		alter func(dir, deleg string) error
		want  []string
		not   string
	}{
		{"all the user's", me, nil, nil, ""},
		{"dir of another user", me + 1, nil, []string{"member dir ", "with mode 0700, not owned by writ alone: chown -R writ ", "&& chmod -R go-w "}, ""},
		{"dir a file", me, func(dir, _ string) error {
			if err := os.RemoveAll(dir); err != nil {
				return err
			}
			return os.WriteFile(dir, nil, 0o600)
		}, []string{"member dir ", "is not a directory: replace it with a directory owned by writ"}, "chown"},
		{"dir a link", me, func(dir, _ string) error {
			if err := os.Rename(dir, dir+".real"); err != nil {
				return err
			}
			return os.Symlink(dir+".real", dir)
		}, []string{"member dir ", "is a symbolic link: replace it with a directory owned by writ"}, "chown"},
		{"key readable by the group", me, func(dir, _ string) error { return os.Chmod(filepath.Join(dir, memberKeys), 0o640) }, []string{"member key ", "mode 0640", "&& chmod 600 "}, ""},
		{"key readable by others", me, func(dir, _ string) error { return os.Chmod(filepath.Join(dir, memberKeys), 0o644) }, []string{"member key ", "mode 0644", "&& chmod 600 "}, ""},
		{"dir writable by others", me, func(dir, _ string) error { return os.Chmod(dir, 0o777) }, []string{"member dir ", "mode 0777"}, ""},
		{"dir writable by the group", me, func(dir, _ string) error { return os.Chmod(dir, 0o770) }, []string{"member dir ", "mode 0770"}, ""},
		{"key writable by others", me, func(dir, _ string) error { return os.Chmod(filepath.Join(dir, memberKeys), 0o666) }, []string{"member key ", "mode 0666", "chmod 600"}, ""},
		{"key missing", me, func(dir, _ string) error { return os.Remove(filepath.Join(dir, memberKeys)) }, []string{"member key: ", "no such file"}, ""},
		{"delegation writable by the group", me, func(_, deleg string) error { return os.Chmod(deleg, 0o620) }, []string{"delegation ", "mode 0620", "chmod go-w"}, ""},
		{"delegation a link", me, func(dir, deleg string) error {
			if err := os.Rename(deleg, deleg+".real"); err != nil {
				return err
			}
			return os.Symlink(deleg+".real", deleg)
		}, []string{"delegation ", "is a symbolic link: replace it with a regular file owned by writ"}, "chown"},
		{"delegation missing", me, func(_, deleg string) error { return os.Remove(deleg) }, []string{"delegation: ", "no such file"}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "job")
			deleg := filepath.Join(dir, memberDeleg)
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			for _, f := range []string{filepath.Join(dir, memberKeys), deleg} {
				if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if c.alter != nil {
				if err := c.alter(dir, deleg); err != nil {
					t.Fatal(err)
				}
			}
			err := memberOwned(dir, deleg, "writ", c.uid)
			if c.want == nil {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("accepted")
			}
			for _, w := range c.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("%q lacks %q", err, w)
				}
			}
			if c.not != "" && strings.Contains(err.Error(), c.not) {
				t.Errorf("%q suggests %q", err, c.not)
			}
		})
	}
}

func TestMemberRunUnprivilegedUnchanged(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("checks the start without root")
	}
	path, _ := setup(t)
	dir := filepath.Join(t.TempDir(), "job")
	if _, err := exec(t, "", "member", "init", "-dir", dir); err != nil {
		t.Fatal(err)
	}
	k, err := keys.Load(filepath.Join(dir, memberKeys))
	if err != nil {
		t.Fatal(err)
	}
	pool, err := sig.GenerateKey(sig.Ed25519, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pp := pool.Public()
	d := delegation.Delegation{ChainID: []byte("c"), Pool: must(op.NewPubKey(sig.Ed25519, pp.AppendBytes(nil))), Member: k.NodePublic(),
		WireGuard: k.WireGuardPublic(), NotAfter: 1 << 40, TrustHeight: 1}
	if err := d.Sign(&pool, rand.Reader); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, memberDeleg), d.Append(nil), 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := exec(t, "", "member", "run", "-dir", dir, "-config", path); !errors.Is(err, errNotRoot) {
		t.Fatalf("member run without root: %v", err)
	}
}

func TestMemberPreflightOnlyAsRoot(t *testing.T) {
	me, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	dir := filepath.Join(t.TempDir(), "job")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	deleg := filepath.Join(dir, memberDeleg)
	for _, f := range []string{filepath.Join(dir, memberKeys), deleg} {
		if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		name string
		user string
		euid int
		want string
	}{
		{"not root", me.Username, 1000, ""},
		{"root, no user", "", 0, errNoUser.Error()},
		{"root checks the files", me.Username, 0, "member key "},
	} {
		t.Run(c.name, func(t *testing.T) {
			cfg := config.Default()
			cfg.User = c.user
			err := memberPreflight(&cfg, dir, deleg, c.euid)
			if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
		})
	}
}

func TestDelegationOnlyFromARegularFile(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	if err := os.WriteFile(real, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		path string
		want error
	}{{link, errLink}, {fifo, errNotRegular}, {sub, errNotRegular}} {
		got := make(chan error, 1)
		go func() {
			_, err := readDelegation(c.path)
			got <- err
		}()
		select {
		case err := <-got:
			if !errors.Is(err, c.want) {
				t.Errorf("%s: got %v, want %v", filepath.Base(c.path), err, c.want)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("%s: reading blocked", filepath.Base(c.path))
		}
	}
	if _, err := readDelegation(real); err == nil || errors.Is(err, errLink) || errors.Is(err, errNotRegular) {
		t.Fatalf("a regular file: %v", err)
	}
}

func TestStatusFile(t *testing.T) {
	shared := t.TempDir()
	if err := os.Chmod(shared, 0o777); err != nil {
		t.Fatal(err)
	}
	sockets, err := os.MkdirTemp("/tmp", "ws")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(sockets) })
	good := filepath.Join(sockets, "status.sock")
	me := strconv.Itoa(os.Geteuid())
	for _, c := range []struct {
		name   string
		path   string
		reader string
		serves bool
		socket bool
	}{
		{"a pool member", good, me, false, false},
		{"off", "", me, true, false},
		{"a directory others can write", filepath.Join(shared, "status.sock"), me, true, false},
		{"an unknown reader", good, "writ-no-such-user", true, false},
		{"served", good, me, true, true},
	} {
		f, err := statusFile(c.path, c.reader, c.serves)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if (f.Name() != os.DevNull) != c.socket {
			t.Fatalf("%s: %s", c.name, f.Name())
		}
		l, err := net.FileListener(f)
		f.Close()
		if (err == nil) != c.socket {
			t.Fatalf("%s: listener %v", c.name, err)
		}
		if l == nil {
			continue
		}
		go func() {
			if a, err := l.Accept(); err == nil {
				a.Write([]byte("ok"))
				a.Close()
			}
		}()
		info, err := os.Lstat(c.path)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", c.name, info, err)
		}
		conn, err := net.Dial("unix", c.path)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(conn)
		conn.Close()
		l.Close()
		if string(b) != "ok" {
			t.Fatalf("%s: %q", c.name, b)
		}
	}
}

type fakeGateway struct {
	installed, rechecked, suspended int
	was                             string
	off                             bool
	err, removeErr                  error
}

func (g *fakeGateway) Remove() error { return g.removeErr }

func (g *fakeGateway) Recheck() (string, error) {
	g.rechecked++
	return g.was, g.err
}

func (g *fakeGateway) Suspend() (bool, error) {
	g.suspended++
	return g.off, g.err
}

func TestGatewayStart(t *testing.T) {
	for _, c := range []struct {
		name       string
		ready      bool
		readyErr   error
		installErr error
		restoreErr error
		installed  bool
		restored   []bool
	}{
		{"anchor in force", true, nil, nil, nil, true, nil},
		{"not hooked", false, nil, nil, nil, false, []bool{true}},
		{"not hooked, restore failed", false, nil, nil, errors.New("sysctl"), false, []bool{false}},
		{"pf unreadable", true, errors.New("pfctl"), nil, nil, false, []bool{true}},
		{"install failed", true, nil, errors.New("sysctl"), nil, false, []bool{true}},
		{"install and restore failed", true, nil, errors.New("sysctl"), errors.New("sysctl"), false, []bool{false}},
	} {
		g := &fakeGateway{}
		var stopped []bool
		installs, restores := 0, 0
		s := &gatewaySteps{
			ready: func() (bool, error) { return c.ready, c.readyErr },
			install: func() (gatewayKernel, error) {
				installs++
				if c.installErr != nil {
					return nil, c.installErr
				}
				return g, nil
			},
			restore: func() error { restores++; return c.restoreErr },
			stopped: func(restored bool) { stopped = append(stopped, restored) },
			log:     io.Discard,
		}
		got, err := s.start()
		wantInstalls := 0
		if c.ready && c.readyErr == nil {
			wantInstalls = 1
		}
		if (got != nil) != c.installed || (err == nil) != c.installed || installs != wantInstalls || restores != len(c.restored) || !slices.Equal(stopped, c.restored) {
			t.Errorf("%s: gateway %v %v, installs %d, restores %d, stopped %v", c.name, got, err, installs, restores, stopped)
		}
	}
}

func TestGatewayStop(t *testing.T) {
	for _, c := range []struct {
		name     string
		err      error
		restored bool
		log      string
	}{{"restored", nil, true, ""}, {"not restored", errors.New("sysctl"), false, "isolation is kept"}} {
		var stopped []bool
		var log strings.Builder
		s := &gatewaySteps{stopped: func(restored bool) { stopped = append(stopped, restored) }, log: &log}
		s.stop(&fakeGateway{removeErr: c.err})
		if !slices.Equal(stopped, []bool{c.restored}) || !strings.Contains(log.String(), c.log) || (c.log == "") != (log.Len() == 0) {
			t.Errorf("%s: stopped %v log %q", c.name, stopped, log.String())
		}
	}
}

func TestGatewayTick(t *testing.T) {
	for _, c := range []struct {
		name                 string
		ready                bool
		err                  error
		was                  string
		off                  bool
		rechecked, suspended int
		log                  string
	}{
		{"in force", true, nil, "", false, 1, 0, ""},
		{"turned off by another tool", true, nil, "0", false, 1, 0, "turned on again"},
		{"anchor unhooked", false, nil, "", true, 0, 1, "turned off until"},
		{"pfctl timed out while the anchor is in force", true, errors.New("pfctl timed out"), "", true, 0, 0, "checked again at the next tick"},
		{"pfctl failed while the anchor is missing", false, errors.New("pfctl failed"), "", true, 0, 0, "pfctl failed"},
		{"unhooked, already off", false, nil, "", false, 0, 1, "does not evaluate"},
	} {
		g := &fakeGateway{was: c.was, off: c.off}
		var log strings.Builder
		s := &gatewaySteps{unread: 3, ready: func() (bool, error) { return c.ready, c.err }, log: &log}
		s.tick(g)
		if g.rechecked != c.rechecked || g.suspended != c.suspended || !strings.Contains(log.String(), c.log) || (c.log == "") != (log.Len() == 0) {
			t.Errorf("%s: rechecked %d suspended %d log %q", c.name, g.rechecked, g.suspended, log.String())
		}
	}
}

func TestGatewayTickPfUnreadInARow(t *testing.T) {
	timeout := errors.New("pfctl timed out")
	for _, c := range []struct {
		name      string
		reads     []error
		suspended int
	}{
		{"fewer failures than the bound", []error{timeout, timeout}, 0},
		{"as many failures as the bound", []error{timeout, timeout, timeout}, 1},
		{"a read in between starts over", []error{timeout, timeout, nil, timeout, timeout}, 0},
	} {
		g := &fakeGateway{off: true}
		i := 0
		s := &gatewaySteps{unread: 3, ready: func() (bool, error) { i++; return true, c.reads[i-1] }, log: io.Discard}
		for range c.reads {
			s.tick(g)
		}
		if g.suspended != c.suspended {
			t.Errorf("%s: suspended %d, want %d", c.name, g.suspended, c.suspended)
		}
	}
}

func TestGatewayTickSuspendedUnrecorded(t *testing.T) {
	for _, c := range []struct {
		off  bool
		want string
	}{{true, "turned off, its record not updated"}, {false, "forwarding not turned off"}} {
		var log strings.Builder
		s := &gatewaySteps{ready: func() (bool, error) { return false, nil }, log: &log}
		s.tick(&fakeGateway{off: c.off, err: errors.New("disk full")})
		if !strings.Contains(log.String(), c.want) {
			t.Errorf("off %v: %q", c.off, log.String())
		}
	}
}

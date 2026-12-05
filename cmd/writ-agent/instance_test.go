//go:build linux || darwin

package main

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/crn4/writ/agent/config"
)

func TestRunDir(t *testing.T) {
	uid := uint32(os.Getuid())
	cases := []struct {
		name    string
		prepare func(base string)
		path    string
		owner   uint32
		made    bool
		err     error
		fails   bool
	}{
		{name: "a file directly in the base", path: "writ-agent.pid"},
		{name: "a missing directory is made", path: "writ-agent/writ-agent.pid", owner: uid, made: true},
		{name: "an existing directory is kept", prepare: func(b string) { os.Mkdir(filepath.Join(b, "writ-agent"), 0o755) }, path: "writ-agent/writ-agent.lock", owner: uid, made: true},
		{name: "a closed directory is kept", prepare: func(b string) { os.Mkdir(filepath.Join(b, "writ-agent"), 0o700) }, path: "writ-agent/writ-agent.lock", owner: uid, made: true},
		{name: "a link in place of the directory", prepare: func(b string) { os.Symlink(os.TempDir(), filepath.Join(b, "writ-agent")) }, path: "writ-agent/writ-agent.pid", owner: uid, err: errOwner},
		{name: "a directory others can write", prepare: func(b string) {
			os.Mkdir(filepath.Join(b, "writ-agent"), 0o777)
			os.Chmod(filepath.Join(b, "writ-agent"), 0o777)
		}, path: "writ-agent/writ-agent.pid", owner: uid, err: errOwner},
		{name: "a directory of another owner", path: "writ-agent/writ-agent.pid", owner: uid + 1, made: true, err: errOwner},
		{name: "a file in place of the directory", prepare: func(b string) { os.WriteFile(filepath.Join(b, "writ-agent"), nil, 0o600) }, path: "writ-agent/writ-agent.pid", owner: uid, err: errOwner},
		{name: "deeper than one level is left alone", path: "a/b/writ-agent.pid", owner: uid},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			base := t.TempDir()
			if c.prepare != nil {
				c.prepare(base)
			}
			err := runDir(base+"/", filepath.Join(base, c.path), c.owner)
			if c.err != nil && !errors.Is(err, c.err) || c.err == nil && err != nil {
				t.Fatalf("got %v, want %v", err, c.err)
			}
			info, serr := os.Lstat(filepath.Dir(filepath.Join(base, c.path)))
			if c.made && (serr != nil || !info.IsDir()) {
				t.Fatalf("no directory: %v", serr)
			}
			if !c.made && c.prepare == nil && filepath.Dir(c.path) != "." && serr == nil {
				t.Fatal("a directory was made")
			}
		})
	}
}

func TestRunDirsOutsideRun(t *testing.T) {
	cfg := config.Default()
	base := t.TempDir()
	cfg.Routes.Lock, cfg.Routes.Pid, cfg.Routes.State, cfg.Gateway.State = filepath.Join(base, "x", "l"), filepath.Join(base, "x", "p"), filepath.Join(base, "x", "s"), filepath.Join(base, "x", "g")
	cfg.Status.Socket = filepath.Join(base, "x", "status.sock")
	if err := runDirs(&cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(base, "x")); err == nil {
		t.Fatal("a directory outside the run directory was made")
	}
}

func TestWriteBackKeepsOwnerAndMode(t *testing.T) {
	groups, _ := os.Getgroups()
	other := -1
	for _, g := range groups {
		if g != os.Getgid() {
			other = g
			break
		}
	}
	cases := []struct {
		name string
		mode os.FileMode
		uid  int
		gid  int
		root bool
	}{
		{name: "private", mode: 0o600, uid: -1, gid: -1},
		{name: "readable by the group", mode: 0o640, uid: -1, gid: -1},
		{name: "readable by all", mode: 0o644, uid: -1, gid: -1},
		{name: "read only", mode: 0o400, uid: -1, gid: -1},
		{name: "another group of the caller", mode: 0o640, uid: -1, gid: other},
		{name: "another user, as root", mode: 0o600, uid: 1, gid: 1, root: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.root && os.Geteuid() != 0 {
				t.Skip("needs root")
			}
			if c.gid == -1 && c.name == "another group of the caller" {
				t.Skip("the caller has one group")
			}
			file := filepath.Join(t.TempDir(), "x.draft")
			if err := os.WriteFile(file, []byte("old"), 0o600); err != nil {
				t.Fatal(err)
			}
			if c.uid != -1 || c.gid != -1 {
				if err := os.Chown(file, c.uid, c.gid); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Chmod(file, c.mode); err != nil {
				t.Fatal(err)
			}
			_, before, err := readDraft(file)
			if err != nil {
				t.Fatal(err)
			}
			if err := writeBack(file, before, []byte("new")); err != nil {
				t.Fatal(err)
			}
			after, err := os.Stat(file)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := os.ReadFile(file)
			s0, s1 := before.Sys().(*syscall.Stat_t), after.Sys().(*syscall.Stat_t)
			if string(b) != "new" || after.Mode().Perm() != c.mode || s0.Uid != s1.Uid || s0.Gid != s1.Gid {
				t.Fatalf("%q mode %v uid %d→%d gid %d→%d", b, after.Mode().Perm(), s0.Uid, s1.Uid, s0.Gid, s1.Gid)
			}
			left, _ := filepath.Glob(filepath.Join(filepath.Dir(file), ".sign-*"))
			if len(left) != 0 {
				t.Fatalf("temporary files left: %v", left)
			}
		})
	}
}

func TestReadDraftRegularOnly(t *testing.T) {
	dir := t.TempDir()
	target, link, big := filepath.Join(dir, "target"), filepath.Join(dir, "link"), filepath.Join(dir, "big")
	if err := os.WriteFile(target, []byte("draft"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(big, make([]byte, maxDraft+1), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		path string
		ok   bool
	}{{target, true}, {dir, false}, {link, false}, {big, false}, {filepath.Join(dir, "missing"), false}} {
		if b, _, err := readDraft(c.path); (err == nil) != c.ok || c.ok && string(b) != "draft" {
			t.Fatalf("%s: %q %v", c.path, b, err)
		}
	}
}

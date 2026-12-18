//go:build linux || darwin

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/join"
	"github.com/crn4/writ/agent/keys"
	"github.com/crn4/writ/bundle"
	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/internal/osfile"
	"github.com/crn4/writ/invite"
	"github.com/crn4/writ/invite/mailbox"
	"github.com/crn4/writ/optext"
)

const (
	maxTicketLine = 1024
	boxTimeout    = 30 * time.Second
)

var (
	errJoinRoot = errors.New("join runs as root: it writes the agent's config and gives its directory to the agent's user")
	errExists   = errors.New("already exists: join sets up a new agent only; remove it to join again")
)

type joinSetup struct {
	config, genesis, dir, user string
	name, runBase              string
	uid, gid, root             uint32
	used                       string
	k                          *keys.Keys
	t                          invite.Ticket
	made                       []string
}

func joinDefaults() (dir, user string) {
	if runtime.GOOS == "darwin" {
		return "/var/db/writ-agent", "_writ"
	}
	return "/var/lib/writ-agent", "writ"
}

func joinCmd(args []string, in io.Reader, out io.Writer) error {
	dirDefault, userDefault := joinDefaults()
	fs := flag.NewFlagSet("join", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	path := fs.String("config", defaultConfig, "agent config to write")
	dir := fs.String("dir", dirDefault, "the agent's directory to create")
	usr := fs.String("user", userDefault, "user the agent runs as")
	name := fs.String("name", "", "the device's name in the network")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *name == "" {
		return errUsage
	}
	if !codec.ValidLabel([]byte(*name)) {
		return fmt.Errorf("name %q: use 1-%d of a-z, 0-9 and -", *name, codec.MaxLabelSize)
	}
	s := &joinSetup{config: filepath.Clean(*path), dir: filepath.Clean(*dir), user: *usr, name: *name, runBase: config.RunDir}
	if err := s.paths(); err != nil {
		return err
	}
	if os.Geteuid() != 0 {
		return errJoinRoot
	}
	var err error
	if s.uid, s.gid, err = lookup(s.user); err != nil {
		return fmt.Errorf("user %s: %w", s.user, err)
	}
	return s.run(in, out, func(t invite.Ticket) (join.Box, error) { return mailbox.New(t, boxTimeout, time.Now) })
}

func (s *joinSetup) paths() error {
	if !filepath.IsAbs(s.config) || !filepath.IsAbs(s.dir) {
		return errors.New("-config and -dir must be absolute paths")
	}
	s.genesis = filepath.Join(filepath.Dir(s.config), "genesis.json")
	s.used = filepath.Join(s.runBase, "writ-agent", "writ-agent.invitations")
	if s.config == s.genesis || s.config == s.dir || s.dir == s.genesis || strings.HasPrefix(s.config, s.dir+"/") {
		return errors.New("-config must not be genesis.json, -dir or a file in -dir")
	}
	return nil
}

func (s *joinSetup) run(in io.Reader, out io.Writer, newBox func(invite.Ticket) (join.Box, error)) error {
	if err := s.check(); err != nil {
		return err
	}
	lock, ok, err := tryLock(s.used+".lock", s.root)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("another join is running")
	}
	defer lock.Close()
	r := bufio.NewReaderSize(in, maxTicketLine)
	fmt.Fprint(out, "the invitation from the owner's computer: ")
	line, err := r.ReadSlice('\n')
	if err != nil && !(errors.Is(err, io.EOF) && len(line) > 0) {
		return fmt.Errorf("invitation: %w", err)
	}
	if s.t, err = invite.ParseTicket(strings.TrimSpace(string(line))); err != nil {
		return err
	}
	now := time.Now()
	if err := join.Fresh(s.t, now); err != nil {
		return err
	}
	if _, err := s.agentConfig([]bundle.Entry{{URL: s.t.URL}}, 0, 1, [32]byte{}); err != nil {
		return err
	}
	if err := join.MarkUsed(s.used, s.t, now); err != nil {
		return err
	}
	box, err := newBox(s.t)
	if err != nil {
		return err
	}
	if c, ok := box.(interface{ Release() }); ok {
		defer c.Release()
	}
	return s.enroll(r, out, box)
}

func (s *joinSetup) enroll(r *bufio.Reader, out io.Writer, box join.Box) error {
	var err error
	if s.k, err = keys.Generate(rand.Reader); err != nil {
		return err
	}
	platform := invite.MacOS
	if runtime.GOOS == "linux" {
		platform = invite.Linux
	}
	j := &join.Join{Ticket: s.t, Request: invite.Request{Node: s.k.NodePublic(), WireGuard: s.k.WireGuardPublic(), Name: []byte(s.name), Platform: platform},
		Key: &s.k.Node, Box: box, Codes: join.Terminal(r, out), Out: out, Now: time.Now, Rand: rand.Reader}
	var notAfter uint64
	j.Save = func(o *invite.Offer) error {
		notAfter = o.Op.NotAfter
		return s.save(o)
	}
	height, err := j.Run(context.Background())
	switch {
	case err == nil:
		fmt.Fprintf(out, "added at block %d\nstart the agent: %s\n", height, startHint())
	case keepFiles(err):
		fmt.Fprintf(out, "the files stay. Start the agent (%s): if `writ-agent status` does not show this node by %s, it was not added: remove %s, %s and %s and ask for a new invitation\n",
			startHint(), optext.Stamp(notAfter), s.config, s.genesis, s.dir)
	default:
		s.undo()
	}
	return err
}

func keepFiles(err error) bool {
	return err == nil || errors.Is(err, join.ErrUnknown) || errors.Is(err, join.ErrRefused)
}

func startHint() string {
	if runtime.GOOS == "darwin" {
		return "install the launchd daemon (docs/agent.md, macOS service)"
	}
	return "systemctl enable --now writ-agent"
}

func (s *joinSetup) check() error {
	if s.uid == 0 || s.uid == s.root {
		return errRoot
	}
	for _, p := range []string{s.config, s.genesis, s.dir} {
		if _, err := os.Lstat(p); err == nil {
			return fmt.Errorf("%s %w", p, errExists)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err := os.MkdirAll(filepath.Dir(s.config), 0o755); err != nil {
		return err
	}
	for _, d := range []string{filepath.Dir(s.config), filepath.Dir(s.dir)} {
		if err := owned(d, s.root); err != nil {
			return err
		}
	}
	return runDir(s.runBase, s.used, s.root)
}

type joinedConfig struct {
	Dir     string          `json:"dir"`
	User    string          `json:"user"`
	Genesis string          `json:"genesis"`
	Anchors []config.Anchor `json:"anchors"`
	Light   struct {
		TrustHeight int64  `json:"trust_height"`
		TrustHash   string `json:"trust_hash"`
	} `json:"light"`
	Control struct {
		Socket string `json:"socket"`
	} `json:"control"`
	Endpoints struct {
		RelayPort uint16 `json:"relay_port,omitempty"`
	} `json:"endpoints"`
}

func (s *joinSetup) agentConfig(anchors []bundle.Entry, relayPort uint16, trustHeight uint64, trustHash [32]byte) ([]byte, error) {
	c := joinedConfig{Dir: s.dir, User: s.user, Genesis: s.genesis}
	for _, e := range anchors {
		u, err := url.Parse(e.URL)
		if err != nil {
			return nil, err
		}
		a := config.Anchor{URL: e.URL, Reflect: u.Host}
		if e.URL == s.t.URL {
			anchor := genesis.KeyOf(s.t.Anchor)
			a.Key = &anchor
		}
		if e.Relay.IsValid() {
			a.Relay = e.Relay.String()
		}
		c.Anchors = append(c.Anchors, a)
	}
	c.Light.TrustHeight, c.Light.TrustHash = int64(trustHeight), hex.EncodeToString(trustHash[:])
	c.Control.Socket = filepath.Join(s.dir, "control.sock")
	c.Endpoints.RelayPort = relayPort
	b, err := json.MarshalIndent(&c, "", "  ")
	if err != nil {
		return nil, err
	}
	b = append(b, '\n')
	check := config.Default()
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&check); err != nil {
		return nil, err
	}
	if err := check.Validate(); err != nil {
		return nil, fmt.Errorf("the agent cannot use this network's anchor address or relay: %w", err)
	}
	return b, nil
}

func (s *joinSetup) save(o *invite.Offer) error {
	n := o.Network
	cfg, err := s.agentConfig(n.Anchors, n.RelayPort(), n.TrustHeight, n.TrustHash)
	if err != nil {
		return err
	}
	g, err := genesis.Marshal(&o.Network.Genesis)
	if err != nil {
		return err
	}
	if err := os.Mkdir(s.dir, 0o700); err != nil {
		return err
	}
	s.made = append(s.made, s.dir)
	if err := osfile.SyncDir(filepath.Dir(s.dir)); err != nil {
		return err
	}
	kf := filepath.Join(s.dir, "agent.key")
	if err := keys.Save(kf, s.k); err != nil {
		return err
	}
	if err := os.Chown(kf, int(s.uid), int(s.gid)); err != nil {
		return err
	}
	if err := os.Chown(s.dir, int(s.uid), int(s.gid)); err != nil {
		return err
	}
	if err := join.WriteNew(s.genesis, g, 0o644); err != nil {
		return err
	}
	s.made = append(s.made, s.genesis)
	if err := join.WriteNew(s.config, cfg, 0o644); err != nil {
		return err
	}
	s.made = append(s.made, s.config)
	return nil
}

func (s *joinSetup) undo() {
	for _, p := range s.made {
		os.RemoveAll(p)
	}
}

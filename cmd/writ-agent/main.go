package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/control"
	"github.com/crn4/writ/agent/keys"
	"github.com/crn4/writ/agent/run"
	"github.com/crn4/writ/agent/statusd"
	"github.com/crn4/writ/delegation"
	"github.com/crn4/writ/draft"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/optext"
)

const (
	usage = `writ-agent run [-config FILE]
writ-agent init [-config FILE]
writ-agent member init -dir DIR
writ-agent member run -dir DIR [-config FILE] [-delegation FILE]
writ-agent status [-config FILE]
writ-agent sign FILE [-config FILE] [-yes]
writ-agent join -name NAME [-config FILE] [-dir DIR] [-user USER]   (the invitation on stdin)
writ-agent route add|del GATEWAY PREFIX [-config FILE] [-replace]
writ-agent route exit GATEWAY [-config FILE]
writ-agent route none [-config FILE]
writ-agent route list [-config FILE]
writ-agent uninstall [-config FILE]`
	defaultConfig = "/etc/writ/agent.json"
	callTimeout   = 15 * time.Second
	memberKeys    = "member.key"
	memberDeleg   = "delegation"
	maxDelegFile  = 4096
	maxDraft      = 1 << 20
	exitError     = 1
	exitEnded     = 3
)

var errUsage = errors.New("usage:\n" + usage)

func main() {
	if err := execute(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "writ-agent:", err)
		os.Exit(exitCode(err))
	}
}

func exitCode(err error) int {
	if errors.Is(err, run.ErrMemberEnded) {
		return exitEnded
	}
	return exitError
}

func childExit(err error) error {
	var e interface{ ExitCode() int }
	if errors.As(err, &e) && e.ExitCode() == exitEnded {
		return fmt.Errorf("the member child: %w", run.ErrMemberEnded)
	}
	return err
}

func execute(args []string, in io.Reader, out io.Writer) error {
	if len(args) == 0 {
		return errUsage
	}
	if args[0] == "member" {
		return member(args[1:], out)
	}
	if args[0] == "join" {
		return joinCmd(args[1:], in, out)
	}
	if args[0] == "member-child" {
		return memberRun(args[1:], true)
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	path := fs.String("config", defaultConfig, "agent config")
	yes := fs.Bool("yes", false, "sign without asking")
	replace := fs.Bool("replace", false, "move a chosen prefix to another gateway")
	var file string
	var words []string
	rest := args[1:]
	if args[0] == "sign" && len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		file, rest = rest[0], rest[1:]
	}
	for args[0] == "route" && len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		words, rest = append(words, rest[0]), rest[1:]
	}
	if err := fs.Parse(rest); err != nil || fs.NArg() != 0 {
		return errUsage
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	switch args[0] {
	case "run":
		return serve(&cfg, *path, []string{"child"})
	case "child":
		return childMain(&cfg)
	case "init":
		return initKeys(&cfg, out)
	case "status":
		return status(&cfg, out)
	case "uninstall":
		return uninstall(&cfg)
	case "route":
		return route(&cfg, words, *replace, out)
	case "sign":
		if file == "" {
			return errUsage
		}
		return sign(&cfg, file, *yes, in, out)
	}
	return errUsage
}

func count(d *draft.Draft) int {
	n := len(d.RootSigs())
	for i := range d.Slots() {
		if d.Signed(i) {
			n++
		}
	}
	return n
}

func initKeys(cfg *config.Config, out io.Writer) error {
	if err := os.MkdirAll(cfg.Dir, 0o700); err != nil {
		return err
	}
	k, err := loadOrGenerate(cfg.Keys())
	if err != nil {
		return err
	}
	pub, wg := k.NodePublic(), k.WireGuardPublic()
	fmt.Fprintf(out, "node %s:%s\nwireguard %s\n", genesis.AlgName(pub.Alg), hex.EncodeToString(pub.Bytes), hex.EncodeToString(wg[:]))
	return nil
}

func readDelegation(path string) (*delegation.Delegation, error) {
	f, err := openRegular(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxDelegFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxDelegFile {
		return nil, delegation.ErrSize
	}
	if len(b) == 0 || b[0] != 0x82 {
		if b, err = base64.StdEncoding.DecodeString(strings.TrimSpace(string(b))); err != nil {
			return nil, err
		}
	}
	var d delegation.Delegation
	if err := d.Decode(b); err != nil {
		return nil, err
	}
	return &d, nil
}

func memberRun(args []string, child bool) error {
	fs := flag.NewFlagSet("member run", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	path := fs.String("config", defaultConfig, "agent config")
	dir := fs.String("dir", "", "directory of the pool member keys")
	deleg := fs.String("delegation", "", "the delegation, raw or base64 (default DIR/delegation)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *dir == "" {
		return errUsage
	}
	if *deleg == "" {
		*deleg = filepath.Join(*dir, memberDeleg)
	}
	keyDir, err1 := filepath.Abs(*dir)
	file, err2 := filepath.Abs(*deleg)
	if err := errors.Join(err1, err2); err != nil {
		return err
	}
	if !child {
		pre, err := config.LoadMember(*path, 1, [32]byte{})
		if err != nil {
			return fmt.Errorf("config: %w", err)
		}
		if err := memberPreflight(&pre, keyDir, file, os.Geteuid()); err != nil {
			return err
		}
	}
	d, err := readDelegation(file)
	if err != nil && child {
		return fmt.Errorf("delegation, read as %s: %w", userName(os.Getuid()), err)
	}
	if err != nil {
		return fmt.Errorf("delegation: %w", err)
	}
	cfg, err := config.LoadMember(*path, d.TrustHeight, d.TrustHash)
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	if child {
		return memberChild(&cfg, filepath.Join(keyDir, memberKeys), d)
	}
	return serve(&cfg, *path, []string{"member-child", "-dir", keyDir, "-delegation", file})
}

func member(args []string, out io.Writer) error {
	if len(args) > 0 && args[0] == "run" {
		return memberRun(args[1:], false)
	}
	if len(args) == 0 || args[0] != "init" {
		return errUsage
	}
	fs := flag.NewFlagSet("member init", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dir := fs.String("dir", "", "directory for the pool member keys")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 || *dir == "" {
		return errUsage
	}
	if err := os.MkdirAll(*dir, 0o700); err != nil {
		return err
	}
	k, err := loadOrGenerate(filepath.Join(*dir, memberKeys))
	if err != nil {
		return err
	}
	pub, wg := k.NodePublic(), k.WireGuardPublic()
	fmt.Fprintf(out, "member %s:%s\nwireguard %s\n", genesis.AlgName(pub.Alg), hex.EncodeToString(pub.Bytes), hex.EncodeToString(wg[:]))
	return nil
}

func userName(uid int) string {
	if u, err := user.LookupId(strconv.Itoa(uid)); err == nil {
		return fmt.Sprintf("user %s", u.Username)
	}
	return fmt.Sprintf("uid %d", uid)
}

func loadOrGenerate(path string) (*keys.Keys, error) {
	k, err := keys.Load(path)
	if !errors.Is(err, os.ErrNotExist) {
		return k, err
	}
	if k, err = keys.Generate(rand.Reader); err != nil {
		return nil, err
	}
	return k, keys.Save(path, k)
}

func sign(cfg *config.Config, file string, yes bool, in io.Reader, out io.Writer) error {
	b, info, err := readDraft(file)
	if err != nil {
		return err
	}
	g, err := run.Genesis(cfg.Genesis)
	if err != nil {
		return err
	}
	lim := g.Params.Limits
	d, err := draft.Decode(b, &lim)
	if err != nil {
		return err
	}
	fmt.Fprint(out, optext.Op(&d.Op, optext.Key))
	if !yes {
		fmt.Fprint(out, "sign with this node's key? [y/N] ")
		line, _ := bufio.NewReader(in).ReadString('\n')
		if strings.TrimSpace(line) != "y" {
			return errors.New("not signed")
		}
	}
	signed, err := control.Sign(cfg.Control.Socket, b, callTimeout)
	if err != nil {
		return err
	}
	back, err := draft.Decode(signed, &lim)
	if err != nil || !bytes.Equal(back.Message(), d.Message()) || count(back) != count(d)+1 {
		return errors.New("the agent answered with another draft")
	}
	if err := writeBack(file, info, signed); err != nil {
		return err
	}
	fmt.Fprintln(out, "signed")
	return nil
}

func readDraft(file string) ([]byte, os.FileInfo, error) {
	f, err := openRegular(file)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	b, err := io.ReadAll(io.LimitReader(f, maxDraft+1))
	if err == nil && len(b) > maxDraft {
		err = fmt.Errorf("%s is longer than %d bytes", file, maxDraft)
	}
	return b, info, err
}

func writeBack(file string, info os.FileInfo, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(file), ".sign-*")
	if err != nil {
		return err
	}
	_, err = tmp.Write(b)
	if err == nil {
		if err = keepOwner(tmp, info); err != nil {
			err = fmt.Errorf("%s: cannot keep its owner: %w", file, err)
		}
	}
	if err == nil {
		err = tmp.Chmod(info.Mode().Perm())
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), file)
	}
	if err != nil {
		os.Remove(tmp.Name())
	}
	return err
}

func status(cfg *config.Config, out io.Writer) error {
	s, err := control.GetStatus(cfg.Control.Socket, callTimeout)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) {
		if line, ok := startingLine(cfg.Status.Socket, callTimeout); ok {
			fmt.Fprintln(out, line)
			return nil
		}
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "node %s\nwireguard %s\nheight %d\nfresh %v\ntunnel up %v\npeers %d\nrelayed %d\nsymmetric nat %v\ndns %s\n", s.Node, s.WireGuard, s.Height, s.Fresh, s.Up, s.Peers, s.Relayed, s.Symmetric, s.DNS)
	for _, r := range s.Routes {
		fmt.Fprintf(out, "route %s via %s: %s\n", r.Prefix, r.Gateway, r.State)
	}
	return nil
}

func startingLine(path string, timeout time.Duration) (string, bool) {
	if path == "" {
		return "", false
	}
	c, err := net.DialTimeout("unix", path, timeout)
	if err != nil {
		return "", false
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout))
	raw, err := io.ReadAll(io.LimitReader(c, maxStartingStatus))
	var st statusd.Status
	if err != nil || json.Unmarshal(raw, &st) != nil {
		return "", false
	}
	switch st.Code {
	case statusd.CodeSnapshot:
		if st.Error != "" {
			return "starting: waiting for a snapshot (" + st.Error + ")", true
		}
		return "starting: waiting for a snapshot", true
	case statusd.CodeStarting:
		return "starting: opening the ledger", true
	}
	return "", false
}

const maxStartingStatus = 64 << 10

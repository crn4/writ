package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/control"
	"github.com/crn4/writ/agent/keys"
	"github.com/crn4/writ/agent/run"
	"github.com/crn4/writ/cli"
	"github.com/crn4/writ/draft"
	"github.com/crn4/writ/genesis"
)

const (
	usage = `writ-agent run [-config FILE]
writ-agent init [-config FILE]
writ-agent member init -dir DIR
writ-agent status [-config FILE]
writ-agent sign FILE [-config FILE] [-yes]
writ-agent route add|del GATEWAY PREFIX [-config FILE] [-replace]
writ-agent route exit GATEWAY [-config FILE]
writ-agent route none [-config FILE]
writ-agent route list [-config FILE]
writ-agent uninstall [-config FILE]`
	defaultConfig = "/etc/writ/agent.json"
	callTimeout   = 15 * time.Second
	memberKeys    = "member.key"
)

var errUsage = errors.New("usage:\n" + usage)

func main() {
	if err := execute(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "writ-agent:", err)
		os.Exit(1)
	}
}

func execute(args []string, in io.Reader, out io.Writer) error {
	if len(args) == 0 {
		return errUsage
	}
	if args[0] == "member" {
		return member(args[1:], out)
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
		return serve(&cfg, *path)
	case "child":
		return childMain(&cfg)
	case "init":
		return initKeys(&cfg, out)
	case "status":
		s, err := control.GetStatus(cfg.Control.Socket, callTimeout)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "node %s\nwireguard %s\nheight %d\nfresh %v\ntunnel up %v\npeers %d\nrelayed %d\nsymmetric nat %v\ndns %s\n", s.Node, s.WireGuard, s.Height, s.Fresh, s.Up, s.Peers, s.Relayed, s.Symmetric, s.DNS)
		for _, r := range s.Routes {
			fmt.Fprintf(out, "route %s via %s: %s\n", r.Prefix, r.Gateway, r.State)
		}
		return nil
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

func member(args []string, out io.Writer) error {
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
	b, err := os.ReadFile(file)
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
	fmt.Fprint(out, cli.Describe(d))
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
	tmp, err := os.CreateTemp(filepath.Dir(file), ".sign-*")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(signed); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	if err := os.Rename(tmp.Name(), file); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	fmt.Fprintln(out, "signed")
	return nil
}

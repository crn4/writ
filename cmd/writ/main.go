package main

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"golang.org/x/term"

	"github.com/crn4/writ/agent/clichain"
	"github.com/crn4/writ/cli"
	"github.com/crn4/writ/cli/config"
	"github.com/crn4/writ/cli/tint"
	"github.com/crn4/writ/keyfile"
)

func main() {
	mode, args := colorMode(os.Args[1:])
	if err := run(mode, args); err != nil {
		d, _ := tint.Choose(mode, term.IsTerminal(int(os.Stderr.Fd())), os.Getenv)
		fmt.Fprintln(os.Stderr, tint.New(d).Paint(tint.Bad, "writ:"), shown(err.Error()))
		os.Exit(1)
	}
}

func shown(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || unicode.IsPrint(r) {
			return r
		}
		return '?'
	}, s)
}

func colorMode(args []string) (string, []string) {
	if len(args) == 0 {
		return "auto", args
	}
	flag := strings.TrimPrefix(strings.TrimPrefix(args[0], "-"), "-")
	switch {
	case args[0] != flag && strings.HasPrefix(flag, "color="):
		return strings.TrimPrefix(flag, "color="), args[1:]
	case args[0] != flag && flag == "color" && len(args) > 1:
		return args[1], args[2:]
	}
	return "auto", args
}

func run(mode string, args []string) error {
	depth, err := tint.Choose(mode, term.IsTerminal(int(os.Stdout.Fd())), os.Getenv)
	if err != nil {
		return err
	}
	home := os.Getenv("WRIT_HOME")
	if home == "" {
		h, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		home = filepath.Join(h, ".writ")
	}
	c, err := config.Load(filepath.Join(home, "config.json"), home)
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	e := &cli.Env{
		Config:     c,
		Out:        os.Stdout,
		Rand:       rand.Reader,
		Now:        func() uint64 { return uint64(time.Now().Unix()) },
		Passphrase: passphrase,
		Prompt:     typed,
		Chain:      clichain.New(),
		In:         os.Stdin,
		System:     newSystem(),
		Paint:      tint.New(depth),
	}
	err = cli.Run(e, args)
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("%w: the file is already there and was kept", err)
	}
	return err
}

func passphrase(name string, confirm bool) ([]byte, error) {
	if path := os.Getenv("WRIT_PASSPHRASE_FILE"); path != "" {
		b, err := keyfile.Read(path)
		if err != nil {
			return nil, fmt.Errorf("passphrase file: %w", err)
		}
		return bytes.TrimRight(b, "\r\n"), nil
	}
	return ask(name, confirm, "; set WRIT_PASSPHRASE_FILE")
}

func ask(name string, confirm bool, hint string) ([]byte, error) {
	in, out, err := openTTY()
	if err != nil {
		return nil, fmt.Errorf("no terminal for the passphrase of %s%s", name, hint)
	}
	defer in.Close()
	if out != in {
		defer out.Close()
	}
	fmt.Fprintf(out, "passphrase for %s: ", name)
	p, err := term.ReadPassword(int(in.Fd()))
	fmt.Fprintln(out)
	if err != nil || !confirm {
		return p, err
	}
	fmt.Fprintf(out, "again: ")
	again, err := term.ReadPassword(int(in.Fd()))
	fmt.Fprintln(out)
	if err != nil {
		return nil, err
	}
	defer clear(again)
	if !bytes.Equal(p, again) {
		clear(p)
		return nil, errors.New("passphrases differ")
	}
	return p, nil
}

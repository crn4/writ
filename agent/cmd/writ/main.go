package main

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/term"

	"github.com/crn4/writ/agent/clichain"
	"github.com/crn4/writ/cli"
	"github.com/crn4/writ/config"
	"github.com/crn4/writ/keyfile"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "writ:", err)
		os.Exit(1)
	}
}

func run() error {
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
		Chain:      clichain.New(),
		In:         os.Stdin,
		System:     newSystem(),
	}
	err = cli.Run(e, os.Args[1:])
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
	in, out, err := openTTY()
	if err != nil {
		return nil, fmt.Errorf("no terminal for the passphrase of %s; set WRIT_PASSPHRASE_FILE", name)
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

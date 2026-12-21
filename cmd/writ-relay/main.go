package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/relayd"
	"github.com/crn4/writ/internal/osfile"
)

const (
	usage         = "writ-relay run [-config FILE]"
	defaultConfig = "/etc/writ/relay.json"
	lockFile      = "lock"
)

var (
	errUsage   = errors.New("usage:\n" + usage)
	errRunning = errors.New("another writ-relay holds the lock of its directory")
)

func main() {
	if err := execute(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "writ-relay:", err)
		os.Exit(1)
	}
}

func execute(args []string) error {
	if len(args) == 0 || args[0] != "run" {
		return errUsage
	}
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	path := fs.String("config", defaultConfig, "relay config")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
		return errUsage
	}
	cfg, err := config.LoadRelay(*path)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return run(ctx, cfg, slog.New(slog.NewTextHandler(os.Stderr, nil)))
}

func run(ctx context.Context, cfg config.Relay, log *slog.Logger) error {
	unlock, err := lock(cfg.Dir)
	if err != nil {
		return err
	}
	defer unlock()
	r, err := relayd.Open(ctx, cfg, log)
	if stopped(ctx, err) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := r.Run(ctx); !stopped(ctx, err) {
		return err
	}
	return nil
}

func stopped(ctx context.Context, err error) bool {
	return errors.Is(err, context.Canceled) && ctx.Err() != nil
}

func lock(dir string) (func(), error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	unlock, err := osfile.Lock(filepath.Join(dir, lockFile))
	if errors.Is(err, osfile.ErrBusy) {
		return nil, fmt.Errorf("%s: %w", dir, errRunning)
	}
	return unlock, err
}

package pf

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

const pfctl = "/sbin/pfctl"

type Ctl struct {
	Timeout time.Duration
	Anchor  string
}

func (c *Ctl) anchor() string {
	if c.Anchor == "" {
		return Anchor
	}
	return c.Anchor
}

func (c *Ctl) run(stdin string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), c.Timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, pfctl, args...)
	cmd.Stdin = strings.NewReader(stdin)
	var out, msg bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &msg
	if err := cmd.Run(); err != nil {
		return out.String(), fmt.Errorf("pfctl %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(msg.String()))
	}
	return out.String() + msg.String(), nil
}

func (c *Ctl) show(what string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), c.Timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, pfctl, "-q", "-a", c.anchor(), what)
	var out, msg bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &msg
	err := cmd.Run()
	if strings.Contains(msg.String(), "Invalid argument") {
		return "", nil
	}
	if err != nil || msg.Len() > 0 {
		return "", fmt.Errorf("pfctl -a %s %s: %v: %s", c.anchor(), what, err, strings.TrimSpace(msg.String()))
	}
	return out.String(), nil
}

func (c *Ctl) Load(text string) error {
	_, err := c.run(text, "-q", "-a", c.anchor(), "-f", "-")
	return err
}

func (c *Ctl) Loaded() (string, error) {
	nat, err := c.show("-sn")
	if err != nil {
		return "", err
	}
	rules, err := c.show("-sr")
	return nat + rules, err
}

func (c *Ctl) Clear() error {
	var errs []error
	for _, what := range []string{"rules", "nat", "Tables"} {
		if _, err := c.run("", "-q", "-a", c.anchor(), "-F", what); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (c *Ctl) FlushStates() error {
	_, err := c.run("", "-q", "-F", "states")
	return err
}

type Status struct {
	Enabled bool
	Filter  bool
	Rdr     bool
	Nat     bool
	Scrub   bool
}

func (c *Ctl) Status() (Status, error) {
	info, err := c.run("", "-q", "-s", "info")
	if err != nil {
		return Status{}, err
	}
	nat, err := c.run("", "-q", "-sn")
	if err != nil {
		return Status{}, err
	}
	rules, err := c.run("", "-q", "-sr")
	if err != nil {
		return Status{}, err
	}
	return Status{Enabled: Enabled(info), Filter: FilterHooked(rules), Rdr: RdrHooked(nat), Nat: NatHooked(nat), Scrub: ScrubHooked(rules)}, nil
}

func (c *Ctl) Enable() (string, error) {
	out, err := c.run("", "-E")
	if err != nil {
		return "", err
	}
	if t, ok := Token(out); ok {
		return t, nil
	}
	return "", fmt.Errorf("pfctl -E: no token in %q", strings.TrimSpace(out))
}

func (c *Ctl) Release(token string) error {
	_, err := c.run("", "-q", "-X", token)
	return err
}

func (c *Ctl) References() (string, error) {
	return c.run("", "-q", "-s", "References")
}

func (s Status) Hooked(exit bool) bool { return s.Filter && (!exit || s.Rdr) }

func (s Status) Forwards() bool { return s.Enabled && s.Filter && s.Nat && s.Scrub }

func (s Status) Gateway(loaded string) bool {
	return s.Forwards() && strings.Contains(loaded, "tag "+forwardTag)
}

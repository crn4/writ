package forwarding

import (
	"context"
	"encoding/hex"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/crn4/writ/agent/clock"
	"golang.org/x/sys/unix"
)

const ipForwarding = "net.inet.ip.forwarding"

func darwinKernel(timeout time.Duration) knob {
	return knob{
		read: func() (string, error) {
			v, err := unix.SysctlUint32(ipForwarding)
			return strconv.FormatUint(uint64(v), 10), err
		},
		write: func(v string) error {
			if err := value(v); err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			out, err := exec.CommandContext(ctx, "/usr/sbin/sysctl", "-w", ipForwarding+"="+v).CombinedOutput()
			if err != nil {
				return fmt.Errorf("sysctl -w %s=%s: %w: %s", ipForwarding, v, err, strings.TrimSpace(string(out)))
			}
			return nil
		},
		boot: func() (string, error) {
			id, err := clock.Boot()
			return hex.EncodeToString(id[:]), err
		},
	}
}

func InstallIPv4(state string, timeout time.Duration) (*IPv4, error) {
	return installIPv4(darwinKernel(timeout), state)
}

func UninstallIPv4(state string, timeout time.Duration) error {
	return uninstallIPv4(darwinKernel(timeout), state)
}

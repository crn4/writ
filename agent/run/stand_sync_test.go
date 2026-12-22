//go:build stand && linux

package run

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/crn4/writ/anchor"
	"github.com/crn4/writ/op"
)

func TestStandRestartAfterQuietBlocks(t *testing.T) {
	sd := newStand(t, func(*standNode, *standNode) {})
	cli := sd.cli
	sd.assert(op.Fact{Kind: op.FactAllow, Source: op.Tag{Path: path("t1", "cli")}, Destination: op.Tag{Path: path("t1", "gw")},
		Ports: must(op.NewPortRanges(op.PortRange{Proto: op.ProtoTCP, Low: 443, High: 443}))})
	within(t, 60*time.Second, "both up with peers", func() bool { return cli.status().Peers == 1 && sd.gw.status().Peers == 1 })
	for _, c := range []struct {
		name  string
		cold  bool
		quiet int64
		most  time.Duration
	}{
		{"warm", false, 60, 15 * time.Second},
		{"cold", true, 60, 20 * time.Second},
	} {
		cli.cmd.Process.Signal(syscall.SIGTERM)
		cli.cmd.Wait()
		if c.cold {
			for _, d := range []string{"ledger", "light"} {
				if err := os.RemoveAll(filepath.Join(cli.cfg.Dir, d)); err != nil {
					t.Fatal(err)
				}
			}
		}
		from := sd.c.Height(0)
		within(t, time.Duration(c.quiet)*quietBlock(t, &sd.c.TN), "quiet blocks", func() bool { return sd.c.Height(0) >= from+c.quiet })
		start := time.Now()
		cli.start(t, sd.bin)
		within(t, c.most, c.name+" restart fresh with its peer", func() bool {
			st := cli.status()
			return st.Fresh && st.Up && st.Peers == 1
		})
		t.Logf("%s restart after %d quiet blocks (head %d): fresh with its peer in %v", c.name, c.quiet, sd.c.Height(0), time.Since(start))
	}
}

func quietBlock(t *testing.T, tn *anchor.Testnet) time.Duration {
	nc, err := anchor.LoadNodeConfig(tn.Home(0))
	if err != nil {
		t.Fatal(err)
	}
	return time.Duration(nc.App.RenewalSeconds)*time.Second + time.Duration(nc.CommitTimeoutMS)*time.Millisecond + time.Second
}

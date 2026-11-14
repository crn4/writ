//go:build live && darwin

package run

import (
	"bufio"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/control"
	"github.com/crn4/writ/agent/keys"
	"github.com/crn4/writ/anchor/anchortest"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
)

const macRoot = "/private/tmp/writ-mac"

func chownAll(t *testing.T, path string, uid, gid int) {
	t.Helper()
	if err := filepath.Walk(path, func(p string, _ os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		return os.Lchown(p, uid, gid)
	}); err != nil {
		t.Fatal(err)
	}
}

func step(t *testing.T, in *bufio.Reader, text string) {
	t.Helper()
	fmt.Printf("\n>>> %s\n>>> press Enter when done: ", text)
	if _, err := in.ReadString('\n'); err != nil {
		t.Fatal(err)
	}
}

func reachesFromHost(to netip.Addr) bool {
	c, err := net.DialTimeout("tcp6", netip.AddrPortFrom(to, 22).String(), 2*time.Second)
	if err != nil {
		return false
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write([]byte("writ")); err != nil {
		return false
	}
	got := make([]byte, 4)
	_, err = io.ReadFull(c, got)
	return err == nil && string(got) == "writ"
}

func TestLiveMacManual(t *testing.T) {
	bin := os.Getenv("WRIT_AGENT_BIN")
	if os.Geteuid() != 0 || bin == "" {
		t.Skip("run as root with WRIT_AGENT_BIN and WRIT_ANCHOR_BIN")
	}
	in := bufio.NewReader(os.Stdin)
	os.RemoveAll(macRoot)
	u, err := user.Lookup("daemon")
	if err != nil {
		t.Fatal(err)
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)

	c := anchortest.New(t, anchorBin, 4)
	c.WaitHeight(0, 3)
	ad := &admin{c: c, key: anchortest.Key(t, "admin")}
	area := must(op.NewArea(op.AreaItem{Path: path("t1"), Subtree: true}))
	grant := op.Op{Counter: 1, Kind: op.KindGrant}
	grant.Body.Grant = op.Grant{Subject: anchortest.Pub(&ad.key), Label: []byte("admin"),
		Caps: must(op.NewCaps(op.Cap{Action: op.ActEnroll, Area: area}, op.Cap{Action: op.ActRule, Area: area})), NodeLimit: 3, DeviceLimit: 3,
		FactLimit: 20, Term: c.Time + 30*params.Day}
	c.Submit(0, c.Sign(&grant, true, &ad.key))
	gen := writeGenesis(t, &c.G)
	via := startRelay(t, c, gen, "127.0.0.1")

	peer := newNode(t, c, gen)
	peer.cfg.Endpoints.Advertise, peer.cfg.Endpoints.Loopback = nil, false
	peer.cfg.Anchors[0].Relay = via.String()
	peer.start()
	defer peer.stop()

	for _, d := range []string{"agent", "sock", "etc"} {
		if err := os.MkdirAll(filepath.Join(macRoot, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	k, err := keys.Generate(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Dir, cfg.User = filepath.Join(macRoot, "agent"), "daemon"
	cfg.Genesis = filepath.Join(macRoot, "etc", "genesis.json")
	gb, err := os.ReadFile(gen)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.Genesis, gb, 0o644); err != nil {
		t.Fatal(err)
	}
	cfg.Anchors = peer.cfg.Anchors
	cfg.Light = peer.cfg.Light
	cfg.Freshness.TTL, cfg.Freshness.Slack, cfg.Freshness.Timeout = config.Duration(30*time.Second), config.Duration(12*time.Second), config.Duration(3*time.Second)
	cfg.Freshness.Lag = config.Duration(8 * time.Second)
	cfg.Endpoints.Interval = config.Duration(5 * time.Second)
	cfg.Control.Socket = filepath.Join(macRoot, "sock", "agent.sock")
	if err := os.Chmod(cfg.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := keys.Save(cfg.Keys(), k); err != nil {
		t.Fatal(err)
	}
	chownAll(t, cfg.Dir, uid, gid)
	chownAll(t, filepath.Join(macRoot, "sock"), uid, gid)
	b, err := json.MarshalIndent(cfg, "", "\t")
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(macRoot, "etc", "agent.json")
	if err := os.WriteFile(cfgPath, b, 0o644); err != nil {
		t.Fatal(err)
	}
	logf, err := os.Create(filepath.Join(macRoot, "agent.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer logf.Close()
	agent := exec.Command(bin, "run", "-config", cfgPath)
	agent.Stdout, agent.Stderr = logf, logf
	if err := agent.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		agent.Process.Signal(os.Interrupt)
		agent.Wait()
	}()
	status := func() control.Status {
		s, _ := control.GetStatus(cfg.Control.Socket, 2*time.Second)
		return s
	}
	within(t, 90*time.Second, "mac agent fresh", func() bool { return status().Fresh && peer.status().Fresh })

	mac := &node{t: t, cfg: cfg, keys: k}
	macEnroll, _ := enrollDraft(ad, mac, "mac")
	peerEnroll, _ := enrollDraft(ad, peer, "peer")
	allow, _ := ad.draft(op.KindAssert, func(b *op.Body) {
		b.Assert = op.Assert{Fact: op.Fact{Kind: op.FactAllow, Source: op.Tag{Path: path("t1", "mac")}, Destination: op.Tag{Path: path("t1", "peer")},
			Ports: must(op.NewPortRanges(op.PortRange{Proto: op.ProtoTCP, Low: 22, High: 22})), Prefixes: must(op.NewPrefixes())}}
	})
	for _, e := range []struct {
		sock string
		b    []byte
	}{{cfg.Control.Socket, macEnroll.Append(nil)}, {peer.cfg.Control.Socket, peerEnroll.Append(nil)}} {
		signed, err := control.Sign(e.sock, e.b, signWait)
		if err != nil {
			t.Fatal(err)
		}
		submit(c, signed)
	}
	submit(c, allow.Append(nil))
	peer.serve(22)
	to := netip.AddrFrom16(dataplane.Address(c.G.Params.NetworkPrefix, peer.keys.NodePublic().Bytes))
	within(t, 90*time.Second, "flow from the Mac through utun", func() bool { return reachesFromHost(to) })
	fmt.Printf("\n>>> baseline: the Mac reaches the peer over utun (status %+v)\n", status())

	logged := func(s string) bool {
		b, _ := os.ReadFile(logf.Name())
		return strings.Contains(string(b), s)
	}
	for _, s := range []struct {
		text  string
		check func()
	}{
		{"put the Mac to sleep for at least 60 seconds (Apple menu → Sleep), then wake it", func() {
			within(t, 120*time.Second, "flow after sleep", func() bool { return reachesFromHost(to) })
			if !logged("tunnel down") {
				t.Error("the agent never went stale during a sleep longer than the TTL")
			}
		}},
		{"switch Wi-Fi to another network, or turn Wi-Fi off and on again", func() {
			within(t, 120*time.Second, "flow after a Wi-Fi change", func() bool { return reachesFromHost(to) })
		}},
		{"join your phone's hotspot", func() {
			within(t, 120*time.Second, "flow on the hotspot", func() bool { return reachesFromHost(to) })
		}},
	} {
		step(t, in, s.text)
		s.check()
		fmt.Printf(">>> ok (status %+v)\n", status())
	}
	fmt.Println("\n>>> all steps passed; the agent log is " + logf.Name())
}

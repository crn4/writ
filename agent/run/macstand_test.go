//go:build stand && macstand && linux

package run

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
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
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
)

const macBase = 41000

func TestMacStand(t *testing.T) {
	host, out, bin := os.Getenv("MACSTAND_HOST"), os.Getenv("MACSTAND_OUT"), os.Getenv("WRIT_AGENT_BIN")
	hold, err := time.ParseDuration(os.Getenv("MACSTAND_HOLD"))
	if host == "" || out == "" || bin == "" || err != nil {
		t.Skip("MACSTAND_HOST, MACSTAND_OUT, MACSTAND_HOLD and WRIT_AGENT_BIN set up the stand")
	}
	u, err := user.Lookup(standUser)
	if err != nil {
		t.Fatal(err)
	}
	uid, _ := strconv.Atoi(u.Uid)
	inner := strings.Fields(run(t, "sh", "-c", "ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1"))[0]
	run(t, "ip", "addr", "add", host+"/32", "dev", "lo")
	ports := fmt.Sprintf("%d-%d", macBase, macBase+11)
	run(t, "nft", "add table ip macstand ; add chain ip macstand pre { type nat hook prerouting priority -100 ; } ; "+
		"add rule ip macstand pre ip daddr "+inner+" tcp dport "+ports+" dnat to "+host+" ; "+
		"add rule ip macstand pre ip daddr "+inner+" udp dport "+ports+" dnat to "+host)

	c := anchortest.NewAt(t, anchorBin, 4, host, macBase)
	c.WaitHeight(0, 3)
	ad := &admin{c: c, key: anchortest.Key(t, "admin")}
	area := must(op.NewArea(op.AreaItem{Path: path("t1"), Subtree: true}))
	grant := op.Op{Counter: 1, Kind: op.KindGrant}
	grant.Body.Grant = op.Grant{Subject: anchortest.Pub(&ad.key), Label: []byte("admin"),
		Caps:      must(op.NewCaps(op.Cap{Action: op.ActEnroll, Area: area}, op.Cap{Action: op.ActRule, Area: area}, op.Cap{Action: op.ActRoute, Area: area})),
		NodeLimit: 16, DeviceLimit: 16, FactLimit: 40, Term: c.Time + 30*params.Day, Guards: must(op.NewSubjects())}
	c.Submit(0, c.Sign(&grant, true, &ad.key))
	gen := writeGenesis(t, &c.G)
	os.Chmod(filepath.Dir(gen), 0o755)
	os.Chmod(gen, 0o644)

	gw := newStandNode(t, c, gen, "", "gw", host, uid)
	gw.cfg.Gateway.Enabled = true
	gw.cfg.Filter = config.Default().Filter
	gw.cfg.Loop = config.Default().Loop
	gw.cfg.Tunnel.ListenPort = 51820
	gw.cfg.Endpoints.Advertise = []string{host + ":51820"}
	for i := range gw.cfg.Anchors {
		gw.cfg.Anchors[i].Reflect = strings.TrimPrefix(c.TN.Reflect(i), "udp://")
	}
	gw.write(t)
	cmd := exec.Command(bin, "run", "-config", gw.path)
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd.Process.Signal(os.Interrupt)
		cmd.Wait()
	})
	within(t, 90*time.Second, "gateway fresh", func() bool { return gw.status().Fresh })
	d, gwRef := ad.draft(op.KindEnroll, func(b *op.Body) {
		b.Enroll = op.Enroll{Node: gw.keys.NodePublic(), WireGuard: gw.keys.WireGuardPublic(), Owner: op.Owner{Area: path("t1")}, Name: []byte("gw"),
			Tags: must(op.NewPaths(path("t1", "gw"))), HasIPv4: true, IPv4: [4]byte{100, 64, 0, 1}}
	})
	b, err := control.Sign(gw.cfg.Control.Socket, d.Append(nil), signWait)
	if err != nil {
		t.Fatal(err)
	}
	submit(c, b)

	k := must(keys.Generate(rand.Reader))
	d, _ = ad.draft(op.KindEnroll, func(b *op.Body) {
		b.Enroll = op.Enroll{Node: k.NodePublic(), WireGuard: k.WireGuardPublic(), Owner: op.Owner{Area: path("t1")}, Name: []byte("mac"),
			Tags: must(op.NewPaths(path("t1", "mac"))), HasIPv4: true, IPv4: [4]byte{100, 64, 0, 2}}
	})
	if _, err := d.Sign(&k.Node, rand.Reader); err != nil {
		t.Fatal(err)
	}
	submit(c, d.Append(nil))
	sd := &stand{t: t, c: c, ad: ad}
	sd.assert(op.Fact{Kind: op.FactRoute, Node: gwRef, Prefixes: must(op.NewPrefixes(sd.pfx("0.0.0.0/0"), sd.pfx("::/0")))})
	sd.assert(op.Fact{Kind: op.FactAllow, Source: op.Tag{Path: path("t1", "mac")}, Destination: op.Tag{Path: path("t1", "gw")},
		Ports: must(op.NewPortRanges(op.PortRange{Proto: op.ProtoTCP, Low: 1, High: 65535}, op.PortRange{Proto: op.ProtoUDP, Low: 1, High: 65535},
			op.PortRange{Proto: 1}, op.PortRange{Proto: 58})),
		Prefixes: must(op.NewPrefixes(sd.pfx("0.0.0.0/0"), sd.pfx("::/0")))})

	macBundle(t, c, gen, k, out)
	id := gw.keys.NodePublic().ID()
	fmt.Fprintf(os.Stderr, "MACSTAND READY gateway=%s\n", hex.EncodeToString(id[:]))
	deadline := time.Now().Add(hold)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(filepath.Join(out, "stop")); err == nil {
			return
		}
		st := gw.status()
		fmt.Fprintf(os.Stderr, "MACSTAND gateway fresh=%v peers=%d\n", st.Fresh, st.Peers)
		time.Sleep(30 * time.Second)
	}
}

func macBundle(t *testing.T, c *anchortest.Cluster, gen string, k *keys.Keys, out string) {
	const root = "/opt/writ-stand"
	cfg := config.Default()
	cfg.User = "_writstand"
	cfg.Dir, cfg.Genesis = root+"/state", root+"/genesis.json"
	cfg.Anchors = nil
	for i := range 4 {
		cfg.Anchors = append(cfg.Anchors, config.Anchor{URL: c.URL(i), Reflect: strings.TrimPrefix(c.TN.Reflect(i), "udp://")})
	}
	cfg.Light.TrustHeight, cfg.Light.TrustHash = 2, hex.EncodeToString(c.BlockHash(0, 2))
	cfg.Light.BlockLag, cfg.Light.Stall = config.Duration(2*time.Second), config.Duration(30*time.Second)
	cfg.Light.ClockDrift = config.Duration(10 * time.Second)
	cfg.Freshness.TTL, cfg.Freshness.Slack, cfg.Freshness.Timeout = config.Duration(8*time.Second), config.Duration(3*time.Second), config.Duration(2*time.Second)
	cfg.Tunnel.Interface = "utun"
	cfg.DNS.Enabled = true
	cfg.DNS.Resolvers = "/etc/resolver"
	cfg.Exit.Resolvers = []string{"9.9.9.9", "2620:fe::fe"}
	cfg.Control.Socket = root + "/run/control.sock"
	cfg.Routes.File = root + "/etc/routes.json"
	cfg.Routes.Pid, cfg.Routes.Lock, cfg.Routes.State = "/var/run/writ-stand.pid", "/var/run/writ-stand.lock", "/var/run/writ-stand.routes"
	for _, d := range []string{"state", "etc", "run"} {
		if err := os.MkdirAll(filepath.Join(out, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := keys.Save(filepath.Join(out, "state", filepath.Base(cfg.Keys())), k); err != nil {
		t.Fatal(err)
	}
	g, err := os.ReadFile(gen)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"genesis.json": g, "agent.json": b} {
		if err := os.WriteFile(filepath.Join(out, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	os.Chmod(filepath.Join(out, "state", filepath.Base(cfg.Keys())), 0o644)
}

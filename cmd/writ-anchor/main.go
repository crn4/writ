package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/cometbft/cometbft/libs/log"

	"github.com/crn4/writ/anchor"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/regen"
	"github.com/crn4/writ/regenfile"
)

const usage = `writ-anchor run HOME
writ-anchor testnet -genesis FILE -dir DIR [-n 4] [-host 127.0.0.1] [-port 26656]
writ-anchor export HOME -out FILE
writ-anchor keys -dir DIR [-n 4]
writ-anchor init HOME -genesis FILE [-peers ID@IP:PORT,... -pulse-peers https://HOST:PORT,...] [-p2p ADDR] [-rpc ADDR] [-service ADDR] [-reflect ADDR]
writ-anchor init HOME -join -trust HEIGHT:HASH -endpoint IP:PORT -genesis FILE -peers ID@IP:PORT,... -pulse-peers https://HOST:PORT,... [-snapshot-max BYTES] [-timeout DUR] [-p2p ADDR] [-rpc ADDR] [-service ADDR] [-reflect ADDR]
writ-anchor regenesis -record FILE -export FILE -dir DIR [-old HOME,...] [-n 4] [-host 127.0.0.1] [-port 26656]`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "run":
		if len(os.Args) != 3 {
			fmt.Fprintln(os.Stderr, usage)
			os.Exit(2)
		}
		err = run(os.Args[2])
	case "testnet":
		err = testnet(os.Args[2:])
	case "export":
		err = export(os.Args[2:])
	case "keys":
		err = keys(os.Args[2:])
	case "init":
		err = initHome(os.Args[2:])
	case "regenesis":
		err = regenesis(os.Args[2:])
	default:
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "writ-anchor:", err)
		os.Exit(1)
	}
}

func run(home string) error {
	watchParent(time.Second, os.Getppid, func() { os.Exit(3) })
	logger := log.NewTMLogger(log.NewSyncWriter(os.Stderr))
	n, err := anchor.OpenNode(home, logger)
	if errors.Is(err, anchor.ErrRemoved) {
		fmt.Fprintln(os.Stderr, "writ-anchor:", err)
		return nil
	}
	if err != nil {
		return err
	}
	select {
	case h := <-n.Removed():
		return removed(n, h, false)
	default:
	}
	if err := n.Start(); err != nil {
		return err
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	select {
	case <-stop:
		return n.Stop()
	case err := <-n.App.Fatal():
		n.Stop()
		return err
	case h := <-n.Removed():
		return removed(n, h, true)
	}
}

func removed(n *anchor.Node, h uint64, started bool) error {
	if err := n.MarkRemoved(h); err != nil {
		return err
	}
	if started {
		n.Stop()
	}
	if err := n.EraseKeys(); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "writ-anchor: removed from the anchor set at height %d; its keys are erased\n", h)
	return nil
}

func testnet(args []string) error {
	tn, fs, parse := network("testnet", args)
	file := fs.String("genesis", "", "writ genesis; its anchors are replaced")
	if err := parse(); err != nil {
		return err
	}
	b, err := os.ReadFile(*file)
	if err != nil {
		return err
	}
	g, err := genesis.Parse(b)
	if err != nil {
		return err
	}
	if err := tn.Generate(&g); err != nil {
		return err
	}
	for i := range tn.Anchors {
		fmt.Printf("%s rpc %s\n", tn.Home(i), tn.RPC(i))
	}
	return nil
}

func export(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("%s", usage)
	}
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	out := fs.String("out", "", "file to write")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *out == "" {
		return fmt.Errorf("%s", usage)
	}
	e, err := anchor.ExportState(args[0])
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, e.Append(nil), 0o644); err != nil {
		return err
	}
	fmt.Printf("height %d, AppHash %x, header %x\n", e.File.Height, e.File.AppHash, e.HeaderHash)
	return nil
}

func network(name string, args []string) (*anchor.Testnet, *flag.FlagSet, func() error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	dir := fs.String("dir", "", "directory of the anchor homes")
	n := fs.Int("n", 4, "anchors")
	host := fs.String("host", "127.0.0.1", "address the anchors listen on")
	port := fs.Int("port", 26656, "first port; anchor i uses port+3i (p2p), port+3i+1 (RPC), port+3i+2 (TLS service)")
	tn := &anchor.Testnet{}
	return tn, fs, func() error {
		if err := fs.Parse(args); err != nil {
			return err
		}
		if *dir == "" || fs.NArg() != 0 {
			return fmt.Errorf("%s", usage)
		}
		abs, err := filepath.Abs(*dir)
		if err != nil {
			return err
		}
		*tn = anchor.Testnet{Dir: abs, Anchors: *n, Host: *host, BasePort: *port, CommitMS: 1000}
		return nil
	}
}

func keys(args []string) error {
	tn, _, parse := network("keys", args)
	if err := parse(); err != nil {
		return err
	}
	anchors, err := tn.Keys()
	if err != nil {
		return err
	}
	ids := tn.NodeIDs()
	var specs []string
	for i, a := range anchors {
		spec, err := anchorSpec(a)
		if err != nil {
			return err
		}
		specs = append(specs, spec)
		fmt.Printf("%s %s %s\n", tn.Home(i), spec, ids[i])
	}
	fmt.Println(strings.Join(specs, ","))
	return nil
}

func regenesis(args []string) error {
	tn, fs, parse := network("regenesis", args)
	recordFile := fs.String("record", "", "signed Regenesis record")
	exportFile := fs.String("export", "", "state of the old chain at H")
	old := fs.String("old", "", "homes of surviving anchors on the old chain, comma separated; each must have the state of the record at H")
	if err := parse(); err != nil {
		return err
	}
	rb, err := os.ReadFile(*recordFile)
	if err != nil {
		return err
	}
	eb, err := os.ReadFile(*exportFile)
	if err != nil {
		return err
	}
	e, err := regenfile.DecodeExport(eb)
	if err != nil {
		return err
	}
	s, err := e.File.State()
	if err != nil {
		return err
	}
	lim := s.Params().Limits
	r, err := regen.Decode(rb, &lim)
	if err != nil {
		return err
	}
	if err := r.Verify(s, e.File.Time); err != nil {
		return err
	}
	for _, home := range strings.Split(*old, ",") {
		if home == "" {
			continue
		}
		if err := anchor.SameExport(home, r); err != nil {
			return err
		}
	}
	if err := tn.Regenesis(r, e); err != nil {
		return err
	}
	for i := range tn.Anchors {
		fmt.Printf("%s rpc %s\n", tn.Home(i), tn.RPC(i))
	}
	return nil
}

func anchorSpec(a genesis.Anchor) (string, error) {
	pk, err := a.Freshness.PubKey()
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s:%x", a.Validator, pk.Bytes), nil
}

func initHome(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("%s", usage)
	}
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	file := fs.String("genesis", "", "writ genesis with every anchor (writ chain genesis -anchors)")
	peers := fs.String("peers", "", "the other anchors' p2p addresses ID@IP:PORT, comma separated; without -join, for a genesis at rules 0 (refused at rules 1 and later, whose anchors have their endpoints in the genesis); with -join, the current anchors: every one while an anchor of the set has no address, at least one when all have one")
	pulse := fs.String("pulse-peers", "", "the other anchors' TLS services https://HOST:PORT, comma separated; without -join, for a genesis at rules 0 (refused at rules 1 and later); with -join, the current anchors: every one while an anchor of the set has no address, at least one when all have one")
	join := fs.Bool("join", false, "an anchor added to a running chain by writ anchor add; it starts from a snapshot of the current anchors")
	trust := fs.String("trust", "", "with -join: HEIGHT:HASH of a block of the chain, as writ chain sync prints it; the snapshot is taken below it and the chain is checked at it")
	snapMax := fs.Uint64("snapshot-max", 1<<30, "with -join: the largest snapshot to download, in bytes")
	timeout := fs.Duration("timeout", 30*time.Second, "with -join: the limit for each request to an anchor")
	endpoint := fs.String("endpoint", "", "with -join: the public IP:PORT of this anchor's TLS service; p2p is on the same IP at the -p2p port")
	def := anchor.DefaultNodeConfig("")
	p2pAddr := fs.String("p2p", def.P2P, "p2p listen address")
	rpc := fs.String("rpc", def.RPC, "CometBFT RPC listen address, a loopback address")
	service := fs.String("service", def.Service, "TLS service listen address")
	reflect := fs.String("reflect", def.Reflect, "UDP reflector listen address")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *file == "" || fs.NArg() != 0 {
		return fmt.Errorf("%s", usage)
	}
	home, err := filepath.Abs(args[0])
	if err != nil {
		return err
	}
	b, err := os.ReadFile(*file)
	if err != nil {
		return err
	}
	g, err := genesis.Parse(b)
	if err != nil {
		return err
	}
	var jt anchor.JoinTrust
	if *join {
		if jt, err = anchor.ParseJoinTrust(*trust); err != nil {
			return err
		}
	} else {
		set := false
		fs.Visit(func(f *flag.Flag) { set = set || f.Name == "trust" || f.Name == "snapshot-max" || f.Name == "timeout" })
		if set {
			return fmt.Errorf("%s", usage)
		}
	}
	done, err := anchor.Init(home, &g, &anchor.Setup{Join: *join, Endpoint: *endpoint, P2P: *p2pAddr, RPC: *rpc, Service: *service, Reflect: *reflect, Peers: list(*peers), PulsePeers: list(*pulse)})
	if err != nil {
		return err
	}
	spec, err := anchorSpec(done.Anchor)
	if err != nil {
		return err
	}
	fmt.Printf("%s: anchor %s, node %s, chain %s with %d anchors, genesis.json sha256 %x\n", home, spec, done.Node, g.ChainID, len(g.Anchors), done.Genesis)
	if *join {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
		defer stop()
		h, err := anchor.JoinFromSnapshot(ctx, home, &g, &anchor.JoinFrom{Trust: jt, Timeout: *timeout, MaxSnapshot: *snapMax, Threads: runtime.NumCPU()})
		if err != nil {
			return fmt.Errorf("%w; the home is left as before writ-anchor init", err)
		}
		fmt.Printf("started from a snapshot at height %d; the chain is checked at height %d; validator sets compared with %d other anchors\n", h.Height, jt.Height, h.Compared)
		if h.Compared == 0 && h.Others > 0 {
			fmt.Println("warning: no other anchor of the set answered, so the proposer priorities come from one anchor only; check the other anchors before you add this one")
		}
		if h.ListsDone {
			fmt.Println("every anchor of the set has an address in the state: -peers and -pulse-peers served the join only and are not kept in node.json")
		}
		line, err := done.Spec()
		if err != nil {
			return err
		}
		fmt.Printf("start it with writ-anchor run %s, and run on the root's home, before or after that (it waits for this anchor to start):\nwrit anchor add %s\n", home, line)
	}
	return nil
}

func list(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

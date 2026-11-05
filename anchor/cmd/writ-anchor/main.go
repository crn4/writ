package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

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
	logger := log.NewTMLogger(log.NewSyncWriter(os.Stderr))
	n, err := anchor.OpenNode(home, logger)
	if err != nil {
		return err
	}
	if err := n.Start(); err != nil {
		return err
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop
	return n.Stop()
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
		*tn = anchor.Testnet{Dir: abs, Anchors: *n, Host: *host, BasePort: *port, EmptyBlocks: 10, CommitMS: 1000}
		return nil
	}
}

func keys(args []string) error {
	tn, _, parse := network("keys", args)
	if err := parse(); err != nil {
		return err
	}
	anchors, _, err := tn.Keys()
	if err != nil {
		return err
	}
	var specs []string
	for i, a := range anchors {
		pk, err := a.Freshness.PubKey()
		if err != nil {
			return err
		}
		spec := fmt.Sprintf("%s:%x", a.Validator, pk.Bytes)
		specs = append(specs, spec)
		fmt.Printf("%s %s\n", tn.Home(i), spec)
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

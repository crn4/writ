package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/cometbft/cometbft/libs/log"

	"github.com/crn4/writ/anchor"
	"github.com/crn4/writ/genesis"
)

const usage = `writ-anchor run HOME
writ-anchor testnet -genesis FILE -dir DIR [-n 4] [-host 127.0.0.1] [-port 26656]`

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
	fs := flag.NewFlagSet("testnet", flag.ContinueOnError)
	file := fs.String("genesis", "", "writ genesis; its anchors are replaced")
	dir := fs.String("dir", "", "directory for the anchor homes")
	n := fs.Int("n", 4, "anchors")
	host := fs.String("host", "127.0.0.1", "address the anchors listen on")
	port := fs.Int("port", 26656, "first port; anchor i uses port+3i (p2p), port+3i+1 (RPC), port+3i+2 (freshness)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *file == "" || *dir == "" || fs.NArg() != 0 {
		return fmt.Errorf("%s", usage)
	}
	b, err := os.ReadFile(*file)
	if err != nil {
		return err
	}
	g, err := genesis.Parse(b)
	if err != nil {
		return err
	}
	abs, err := filepath.Abs(*dir)
	if err != nil {
		return err
	}
	tn := anchor.Testnet{Dir: abs, Anchors: *n, Host: *host, BasePort: *port, EmptyBlocks: 10, CommitMS: 1000}
	if err := tn.Generate(&g); err != nil {
		return err
	}
	for i := range *n {
		fmt.Printf("%s rpc %s\n", tn.Home(i), tn.RPC(i))
	}
	return nil
}

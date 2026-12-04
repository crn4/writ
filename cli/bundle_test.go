package cli

import (
	"encoding/hex"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/crn4/writ/bundle"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/genesis"
)

func TestChainBundle(t *testing.T) {
	s := newShell(t, "a", "u", "srv", "phone")
	s.grant("root", "", "a", adminCaps, 2, "6d")
	s.block("dev block")
	s.grant("a", "root:1", "u", "enroll-own:t1/*,rule:t1/*", 1, "3d")
	s.enroll("a", "root:1", "srv", "t1", "t1")
	s.block("dev block")
	s.enroll("u", "a:1", "phone", "", "t1")
	s.block("dev block")
	devOut := filepath.Join(t.TempDir(), "dev.json")
	if _, err := s.exec("chain bundle -server a:2.0 -endpoint 192.0.2.1:51820 -out " + devOut); err == nil {
		t.Fatal("a bundle of a dev chain")
	}
	f := s.devToChain(t)
	l := s.ledger()
	g := l.Genesis()
	anchor, err := s.e.public("anchor")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := s.e.public("srv")
	if err != nil {
		t.Fatal(err)
	}
	phone, err := s.e.public("phone")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, tc := range []struct {
		name, args string
		server     []byte
		label      string
		urls       []string
		relay      string
		err        error
		fail       string
	}{
		{name: "an area node", args: "-server a:2.0 -endpoint 192.0.2.1:51820", server: srv.Bytes, label: "srv.t1.dev.internal"},
		{name: "a personal node", args: "-server u:1.0 -endpoint [2001:db8::1]:51820 -rpc https://10.0.0.1:26658/", server: phone.Bytes, label: "phone.u.user.dev.internal",
			urls: []string{"https://10.0.0.1:26658"}},
		{name: "with a relay", args: "-server a:2.0 -endpoint 192.0.2.1:51820 -rpc https://10.0.0.1:26658 -relay 192.0.2.1:26662", server: srv.Bytes, label: "srv.t1.dev.internal",
			urls: []string{"https://10.0.0.1:26658"}, relay: "192.0.2.1:26662"},
		{name: "two anchors, a relay at the second", args: "-server a:2.0 -endpoint 192.0.2.1:51820 -rpc https://10.0.0.1:26658,https://10.0.0.2:26658 -relay ,192.0.2.2:26662",
			server: srv.Bytes, label: "srv.t1.dev.internal", urls: []string{"https://10.0.0.1:26658", "https://10.0.0.2:26658"}, relay: "192.0.2.2:26662"},
		{name: "an anchor by name", args: "-server a:2.0 -endpoint 192.0.2.1:51820 -rpc https://anchor.example:26658", err: bundle.ErrAnchorURL},
		{name: "an anchor in 100.64.0.0/10", args: "-server a:2.0 -endpoint 192.0.2.1:51820 -rpc https://100.64.0.1:26658", err: bundle.ErrAnchorURL},
		{name: "an anchor twice", args: "-server a:2.0 -endpoint 192.0.2.1:51820 -rpc https://10.0.0.1:26658,https://10.0.0.1:26658", err: bundle.ErrAnchors},
		{name: "fewer relays than anchors", args: "-server a:2.0 -endpoint 192.0.2.1:51820 -rpc https://10.0.0.1:26658,https://10.0.0.2:26658 -relay 192.0.2.2:26662", err: ErrValue},
		{name: "relays on two ports", args: "-server a:2.0 -endpoint 192.0.2.1:51820 -rpc https://10.0.0.1:26658,https://10.0.0.2:26658 -relay 192.0.2.1:26662,192.0.2.2:443", err: bundle.ErrRelayPort},
		{name: "a relay by name", args: "-server a:2.0 -endpoint 192.0.2.1:51820 -rpc https://10.0.0.1:26658 -relay relay.example:26662", err: bundle.ErrRelay},
		{name: "an unspecified endpoint", args: "-server a:2.0 -endpoint 0.0.0.0:51820", err: ErrValue},
		{name: "an unspecified relay", args: "-server a:2.0 -endpoint 192.0.2.1:51820 -rpc https://10.0.0.1:26658 -relay 0.0.0.0:26662", err: bundle.ErrRelay},
		{name: "not a node", args: "-server root:1.0 -endpoint 192.0.2.1:51820", fail: "not a node in force"},
		{name: "a tag", args: "-server a:2.1 -endpoint 192.0.2.1:51820", fail: "not a node in force"},
		{name: "no such fact", args: "-server a:9.0 -endpoint 192.0.2.1:51820", fail: "not a node in force"},
		{name: "an endpoint by name", args: "-server a:2.0 -endpoint srv.example:51820", err: ErrValue},
		{name: "a plain anchor", args: "-server a:2.0 -endpoint 192.0.2.1:51820 -rpc http://10.0.0.1:26658", err: bundle.ErrAnchorURL},
		{name: "no server", args: "-endpoint 192.0.2.1:51820", err: ErrUsage},
		{name: "no endpoint", args: "-server a:2.0", err: ErrUsage},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "-"))
			before, err := s.e.chainConfig()
			if err != nil {
				t.Fatal(err)
			}
			printed, err := s.exec("chain bundle " + tc.args + " -out " + out)
			after, cerr := s.e.chainConfig()
			if cerr != nil {
				t.Fatalf("chain.json after the command: %v", cerr)
			}
			if tc.err != nil || tc.fail != "" {
				if !reflect.DeepEqual(before.Entry, after.Entry) {
					t.Fatalf("a refused bundle changed the entry: %+v", after.Entry)
				}
				if tc.err != nil && !errors.Is(err, tc.err) || tc.fail != "" && (err == nil || !strings.Contains(err.Error(), tc.fail)) {
					t.Fatalf("%v, want %v %q", err, tc.err, tc.fail)
				}
				if _, err := os.Stat(out); err == nil {
					t.Fatal("a refused bundle was written")
				}
				return
			}
			if err != nil {
				t.Fatalf("%v\n%s", err, printed)
			}
			urls := tc.urls
			if urls == nil {
				urls = before.RPC
			}
			var relays []string
			for _, a := range after.Entry.anchors() {
				if a.Relay != "" {
					relays = append(relays, a.Relay)
				}
			}
			if after.Entry == nil || !strings.Contains(" "+tc.args+" ", " -endpoint "+after.Entry.Endpoint+" ") || strings.Join(relays, ",") != tc.relay ||
				after.Entry.URL != "" || len(after.Entry.Anchors) != len(urls) || after.Entry.Server.Public != hex.EncodeToString(tc.server) {
				t.Fatalf("entry %+v", after.Entry)
			}
			raw, err := os.ReadFile(out)
			if err != nil {
				t.Fatal(err)
			}
			n, err := bundle.Parse(raw)
			if err != nil {
				t.Fatal(err)
			}
			want := netip.AddrFrom16(dataplane.Address(g.Params.NetworkPrefix, tc.server))
			if n.ServerName != tc.label || n.Address != want || string(n.Server.Bytes) != string(tc.server) || !slices.Equal(n.URLs(), urls) || n.Name != "dev" ||
				n.TrustHeight != l.Height()+3 || n.TrustHash != [32]byte{7} || len(n.Keys) != 1 || n.Keys[0] != genesis.KeyOf(anchor) ||
				n.Genesis.ChainID != g.ChainID || tc.relay == "" && len(n.Relays()) != 0 || tc.relay != "" && (len(n.Relays()) != 1 || n.Relays()[0].String() != tc.relay) {
				t.Fatalf("bundle %+v", n)
			}
			if !strings.Contains(printed, tc.label) || !strings.Contains(printed, want.String()) {
				t.Fatalf("printed:\n%s", printed)
			}
			if _, err := s.exec("chain bundle " + tc.args + " -out " + out); !errors.Is(err, os.ErrExist) {
				t.Fatalf("an existing file was replaced: %v", err)
			}
		})
	}
	f.err = ErrUnreachable
	if _, err := s.exec("chain bundle -server a:2.0 -endpoint 192.0.2.1:51820 -out " + filepath.Join(dir, "offline")); !errors.Is(err, errNoHead) {
		t.Fatalf("a bundle without a verified head: %v", err)
	}
}

func TestEnoughAnchors(t *testing.T) {
	for _, c := range []struct {
		listed, set int
		ok          bool
	}{{1, 1, true}, {1, 2, true}, {1, 3, false}, {1, 4, false}, {2, 4, true}, {2, 6, false}, {3, 7, true}, {4, 4, true}} {
		if err := enoughAnchors(c.listed, c.set); (err == nil) != c.ok {
			t.Errorf("%d of %d: %v", c.listed, c.set, err)
		}
	}
}

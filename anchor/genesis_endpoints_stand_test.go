//go:build stand && linux

package anchor

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/op"
)

func (c *standCluster) fresh(i int) int {
	c.t.Helper()
	nonce := make([]byte, 32)
	rand.Read(nonce)
	cl := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: anchortls.Client([]byte(chainID), func() ([]fresh.Anchor, error) { return c.set, nil }, time.Now)}}
	res, err := cl.Post(c.nodes[i].url()+"/fresh", "application/cbor", bytes.NewReader(append([]byte{0x82, 0x02, 0x58, 0x20}, nonce...)))
	if err != nil {
		return 0
	}
	res.Body.Close()
	return res.StatusCode
}

func (c *standCluster) waitFresh(within time.Duration, is ...int) {
	c.t.Helper()
	deadline := time.Now().Add(within)
	for _, i := range is {
		for code := c.fresh(i); code != http.StatusOK; code = c.fresh(i) {
			if time.Now().After(deadline) {
				c.t.Fatalf("node %d answers /fresh %d after %v", i, code, within)
			}
			time.Sleep(300 * time.Millisecond)
		}
	}
}

func (c *standCluster) admits(i, of int) (bool, bool) {
	c.t.Helper()
	n := c.nodes[of]
	ask := func(path string) bool {
		res, err := c.client(i).ABCIQuery(context.Background(), path, nil)
		if err != nil {
			c.t.Fatalf("filter query to %d: %v", i, err)
		}
		return res.Response.Code == 0
	}
	return ask(filterAddr + n.at(n.ports[0])), ask(filterID + n.id)
}

func TestAddressedGenesisAnchorsNeedNoLists(t *testing.T) {
	const a, b, gone = 0, 1, 2
	c := newStand(t, 3, 3)
	c.renew = 3600
	for i := range 3 {
		c.place(i, i, 26656)
	}
	g := c.genesisAt(1, a, b, gone)
	for i := range 3 {
		c.configure(i, nil, nil)
	}
	c.start(a, b, gone)
	c.waitHeight(a, 1, 60*time.Second)
	c.waitLinked(a, b, 3*tick+10*time.Second)
	c.waitLinked(a, gone, 3*tick+10*time.Second)
	c.waitLinked(b, gone, 3*tick+10*time.Second)
	c.waitFresh(30*time.Second, a, b, gone)
	for _, i := range []int{a, b} {
		if addr, id := c.admits(i, gone); !addr || !id {
			t.Fatalf("anchor %d does not admit the third anchor from the genesis: address %v, ID %v", i, addr, id)
		}
	}
	raw, err := hex.DecodeString(g.Anchors[gone].Validator)
	if err != nil {
		t.Fatal(err)
	}
	c.w.time = uint64(time.Now().Unix())
	h := c.submit(a, c.w.anchorSet([]op.ValidatorKey{op.ValidatorKey(raw)}, nil, 1))
	c.exited(gone, 30*time.Second)
	logGone, err := os.ReadFile(filepath.Join(c.nodes[gone].home, "anchor.log"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logGone), "removed from the anchor set") {
		t.Fatalf("the removed anchor exited without saying so:\n%s", tail(string(logGone), 20))
	}
	c.waitHeight(a, h+2, 30*time.Second)
	c.waitHeight(b, h+2, 30*time.Second)
	c.waitFresh(30*time.Second, a, b)
	var mark [2]int64
	for _, i := range []int{a, b} {
		st, err := os.Stat(filepath.Join(c.nodes[i].home, "anchor.log"))
		if err != nil {
			t.Fatal(err)
		}
		mark[i] = st.Size()
	}
	for _, i := range []int{a, b} {
		if addr, id := c.admits(i, gone); addr || id {
			t.Fatalf("anchor %d still admits the removed anchor without a restart: address %v, ID %v", i, addr, id)
		}
	}
	time.Sleep(3 * tick)
	for _, i := range []int{a, b} {
		if p := c.peersNow(i); len(p) != 1 || slices.Contains(p, c.nodes[gone].id) {
			t.Fatalf("anchor %d without a restart has peers %q, want only the other one", i, p)
		}
		lg, err := os.ReadFile(filepath.Join(c.nodes[i].home, "anchor.log"))
		if err != nil {
			t.Fatal(err)
		}
		if after := string(lg[mark[i]:]); strings.Contains(after, c.nodes[gone].ip.String()) {
			t.Fatalf("anchor %d logs the removed anchor's address %s without a restart (CometBFT redials it as a persistent peer):\n%s", i, c.nodes[gone].ip, tail(after, 30))
		}
	}
	c.waitFresh(30*time.Second, a, b)
	c.kill(a)
	c.kill(b)
	var before [2]int64
	for _, i := range []int{a, b} {
		st, err := os.Stat(filepath.Join(c.nodes[i].home, "anchor.log"))
		if err != nil {
			t.Fatal(err)
		}
		before[i] = st.Size()
	}
	c.start(a, b)
	c.waitLinked(a, b, 3*tick+10*time.Second)
	c.waitHeight(a, c.height(b), 60*time.Second)
	c.waitFresh(30*time.Second, a, b)
	time.Sleep(3 * tick)
	for _, i := range []int{a, b} {
		if p := c.peersNow(i); len(p) != 1 || slices.Contains(p, c.nodes[gone].id) {
			t.Fatalf("anchor %d after restart has peers %q, want only the other one", i, p)
		}
		lg, err := os.ReadFile(filepath.Join(c.nodes[i].home, "anchor.log"))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(lg), "snapshot written") || strings.Contains(string(lg), "snapshot skipped") || strings.Contains(string(lg), "the snapshot is not written") {
			t.Fatalf("anchor %d did not write its snapshots:\n%s", i, tail(string(lg), 30))
		}
		if !strings.Contains(string(lg[before[i]:]), "loaded the snapshot") {
			t.Fatalf("anchor %d did not start again from its snapshot:\n%s", i, tail(string(lg[before[i]:]), 30))
		}
		if after := string(lg[before[i]:]); strings.Contains(after, c.nodes[gone].ip.String()) {
			t.Fatalf("anchor %d after restart logs the removed anchor's address %s (CometBFT redials it as a persistent peer):\n%s", i, c.nodes[gone].ip, tail(after, 30))
		}
	}
}

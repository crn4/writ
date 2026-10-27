package anchor

import (
	"bytes"
	"context"
	"testing"
	"time"
)

func (c *cluster) findTx(i int, from int64, tx []byte) int64 {
	c.t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for h := from; ; {
		if h > c.height(i) {
			if time.Now().After(deadline) {
				c.t.Fatalf("anchor %d: the operation is not in blocks %d..%d", i, from, h-1)
			}
			time.Sleep(200 * time.Millisecond)
			continue
		}
		b, err := c.client(i).Block(context.Background(), &h)
		if err != nil {
			c.t.Fatal(err)
		}
		for _, got := range b.Block.Txs {
			if bytes.Equal(got, tx) {
				return h
			}
		}
		h++
	}
}

func TestHaltAndResume(t *testing.T) {
	c := newCluster(t, 4, 0, 0)
	c.waitHeight(0, 3)
	c.kill(2)
	c.kill(3)
	halted := c.waitHalted(0)
	k := key(t, "member")
	tx := c.w.grant(&k, 1)
	if res, err := c.client(0).BroadcastTxSync(context.Background(), tx); err != nil || res.Code != 0 {
		t.Fatalf("a halted chain refused a valid operation in its pool: %v %v", res, err)
	}
	time.Sleep(2 * time.Second)
	if h := c.height(1); h > halted+1 {
		t.Fatalf("two anchors of four made block %d", h)
	}
	c.start(2)
	c.start(3)
	h := c.findTx(0, halted, tx)
	for i := range 4 {
		c.waitHeight(i, h+1)
	}
	c.sameHashes(h+1, 0, 1, 2, 3)
}

func TestRestartAll(t *testing.T) {
	c := newCluster(t, 4, 0, 3)
	c.waitHeight(0, 5)
	k := key(t, "member")
	h := c.submit(0, c.w.grant(&k, 1))
	c.waitHeight(0, h+4)
	top := c.height(0)
	for i := range 4 {
		c.kill(i)
	}
	for i := range 4 {
		c.start(i)
	}
	for i := range 4 {
		c.waitHeight(i, top+3)
	}
	c.sameHashes(top+3, 0, 1, 2, 3)
	c.sameHashes(h+1, 0, 1, 2, 3)
	k2 := key(t, "member 2")
	h2 := c.submit(2, c.w.grant(&k2, 2))
	for i := range 4 {
		c.waitHeight(i, h2+1)
	}
	c.sameHashes(h2+1, 0, 1, 2, 3)
	for i := range 4 {
		c.kill(i)
	}
	halt := h2 + 4
	for i := range 4 {
		nc, err := LoadNodeConfig(c.tn.Home(i))
		if err != nil {
			t.Fatal(err)
		}
		nc.App.HaltHeight = halt
		if err := SaveNodeConfig(c.tn.Home(i), &nc); err != nil {
			t.Fatal(err)
		}
		c.start(i)
	}
	c.waitHeight(0, halt)
	if h := c.waitHalted(0); h != halt {
		t.Fatalf("anchors with halt height %d stopped at %d", halt, h)
	}
	c.sameHashes(halt, 0, 1, 2, 3)
}

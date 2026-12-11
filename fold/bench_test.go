package fold

import (
	"crypto/rand"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

type acceptAll struct{}

func (acceptAll) Verify(sig.Alg, []byte, []byte, *sig.Signature) bool { return true }

func enrollEnvelope(b *testing.B, n *net) *op.Envelope {
	o := op.Op{ChainID: testChain, Author: n.id("A"), HasEra: true, Era: n.eras["a"], Counter: n.counters["A"] + 1,
		NotAfter: n.now + day, Kind: op.KindEnroll}
	o.Body.Enroll = op.Enroll{Node: n.pub("bench"), WireGuard: [32]byte{250}, Owner: op.Owner{Area: path("t1")},
		Name: []byte("bench"), Tags: must(op.NewPaths(path("t1")))}
	msg := op.AppendSigned(nil, &o)
	enc := op.AppendEnvelope(nil, &o, nil, []*sig.Signature{n.signature("A", msg), n.signature("bench", msg)})
	e := new(op.Envelope)
	lim := n.s.Control().Params.Limits
	if err := e.Decode(enc, &lim); err != nil {
		b.Fatal(err)
	}
	return e
}

func benchmarkEnroll(b *testing.B, v Verifier) {
	n := newNet(b)
	n.admin("A", "a", "t1", 1000, 30)
	for i := range 50 {
		n.okErr(n.enroll("A", "a", "n"+string(rune('a'+i%26))+string(rune('a'+i/26)), "t1", "t1"))
	}
	n.s.Commit()
	n.f.verify = v
	e := enrollEnvelope(b, n)
	b.ReportAllocs()
	for b.Loop() {
		m := n.s.Mark()
		if err := n.f.Apply(e, n.now); err != nil {
			b.Fatal(err)
		}
		n.s.Rollback(m)
	}
}

func BenchmarkApplyEnroll(b *testing.B)         { benchmarkEnroll(b, Ed25519P256{}) }
func BenchmarkApplyEnrollNoVerify(b *testing.B) { benchmarkEnroll(b, acceptAll{}) }

func BenchmarkBlockOf100Enrolls(b *testing.B) {
	const block = 100
	n := newNet(b)
	n.admin("A", "a", "t1", 1_000_000, 100_000)
	n.s.Commit()
	n.f.verify = acceptAll{}
	lim := n.s.Control().Params.Limits
	envs := make([]op.Envelope, block)
	encs := make([][]byte, block)
	i := 0
	b.ReportAllocs()
	for b.Loop() {
		b.StopTimer()
		if i/999 != (i+block)/999 {
			n.tick(1)
		}
		for j := range envs {
			i++
			o := op.Op{ChainID: testChain, Author: n.id("A"), HasEra: true, Era: n.eras["a"], Counter: n.counters["A"] + 1,
				NotAfter: n.now + day, Kind: op.KindEnroll}
			key := op.PubKey{Alg: sig.Ed25519, Bytes: make([]byte, 32)}
			key.Bytes[0], key.Bytes[1], key.Bytes[2], key.Bytes[3] = byte(i), byte(i>>8), byte(i>>16), byte(i>>24)
			name := []byte{'n', 0, 0, 0, 0, 0, 0}
			for k, v := 1, i; k < len(name); k, v = k+1, v/26 {
				name[k] = byte('a' + v%26)
			}
			o.Body.Enroll = op.Enroll{Node: key, WireGuard: [32]byte{byte(i), byte(i >> 8), byte(i >> 16), byte(i >> 24), 1},
				Owner: op.Owner{Area: path("t1")}, Name: name, Tags: must(op.NewPaths())}
			encs[j] = op.AppendEnvelope(encs[j][:0], &o, nil, []*sig.Signature{{}, {}})
			if err := envs[j].Decode(encs[j], &lim); err != nil {
				b.Fatal(err)
			}
			n.counters["A"]++
		}
		b.StartTimer()
		for j := range envs {
			if err := n.f.Apply(&envs[j], n.now); err != nil {
				b.Fatal(err)
			}
		}
		n.s.Commit()
	}
}

func BenchmarkSigCacheHit(b *testing.B) {
	n := newNet(b)
	key := n.pub("k")
	msg := make([]byte, 300)
	s := n.signature("k", msg)
	c := must(NewSigCache(Ed25519P256{}, 16))
	c.Verify(key.Alg, key.Bytes, msg, s)
	b.ReportAllocs()
	for b.Loop() {
		if !c.Verify(key.Alg, key.Bytes, msg, s) {
			b.Fatal("miss")
		}
	}
}

func BenchmarkApplyEnrollCached(b *testing.B) {
	benchmarkEnroll(b, must(NewSigCache(Ed25519P256{}, 16)))
}

func BenchmarkFinalize100Enrolls(b *testing.B) {
	const block, reset = 100, 50
	var n *net
	var c *Chain
	errs := make([]error, block)
	encs := make([][]byte, block)
	i, blocks := 0, 0
	b.ReportAllocs()
	for b.Loop() {
		b.StopTimer()
		if blocks%reset == 0 {
			n = newNet(b)
			n.admin("A", "a", "t1", 1_000_000, 100_000)
			c = NewChain(n.s, acceptAll{}, n.now)
		}
		blocks++
		if i/999 != (i+block)/999 {
			n.tick(1)
		}
		for j := range encs {
			i++
			o := op.Op{ChainID: testChain, Author: n.id("A"), HasEra: true, Era: n.eras["a"], Counter: n.counters["A"] + 1,
				NotAfter: n.now + day, Kind: op.KindEnroll}
			key := op.PubKey{Alg: sig.Ed25519, Bytes: make([]byte, 32)}
			key.Bytes[0], key.Bytes[1], key.Bytes[2], key.Bytes[3] = byte(i), byte(i>>8), byte(i>>16), byte(i>>24)
			name := []byte{'n', 0, 0, 0, 0, 0, 0}
			for k, v := 1, i; k < len(name); k, v = k+1, v/26 {
				name[k] = byte('a' + v%26)
			}
			o.Body.Enroll = op.Enroll{Node: key, WireGuard: [32]byte{byte(i), byte(i >> 8), byte(i >> 16), byte(i >> 24), 1},
				Owner: op.Owner{Area: path("t1")}, Name: name, Tags: must(op.NewPaths())}
			encs[j] = op.AppendEnvelope(encs[j][:0], &o, nil, []*sig.Signature{{}, {}})
			n.counters["A"]++
		}
		b.StartTimer()
		if _, err := c.Finalize(encs, n.now, errs); err != nil {
			b.Fatal(err)
		}
		b.StopTimer()
		for _, err := range errs {
			if err != nil {
				b.Fatal(err)
			}
		}
		b.StartTimer()
	}
}

func BenchmarkColdBlock100(b *testing.B) {
	n := newNet(b)
	n.admin("A", "a", "t1", 1000, 30)
	n.hold = true
	for i := range 100 {
		n.okErr(n.enroll("A", "a", fmt.Sprint("cold", i), "t1"))
	}
	txs := n.take()
	errs := make([]error, len(txs))
	for _, mode := range []string{"finalize", "replay"} {
		b.Run(mode, func(b *testing.B) {
			for b.Loop() {
				b.StopTimer()
				c := NewChain(n.s.Rebuilt(), must(NewSigCache(Ed25519P256{}, 12)), n.now)
				run := c.Finalize
				if mode == "replay" {
					run = c.Replay
				}
				b.StartTimer()
				if _, err := run(txs, n.now, errs); err != nil || errs[99] != nil {
					b.Fatal(err, errs[99])
				}
			}
		})
	}
}

func BenchmarkApplyRootGrant(b *testing.B) {
	n := newNet(b)
	n.admin("A", "a", "t1", 1000, 30)
	n.s.Commit()
	n.hold = true
	if err := n.grant("root", "", "bench", "bench", caps("t2", adminActs...), 10, term(30)); err != nil {
		b.Fatal(err)
	}
	n.hold = false
	e := new(op.Envelope)
	lim := n.s.Control().Params.Limits
	if err := e.Decode(n.held[0], &lim); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		m := n.s.Mark()
		if err := n.f.Apply(e, n.now); err != nil {
			b.Fatal(err)
		}
		n.s.Rollback(m)
	}
}

func BenchmarkApplyEnrollP256(b *testing.B) {
	n := newNet(b)
	n.admin("A", "a", "t1", 1000, 30)
	n.s.Commit()
	k := must(sig.GenerateKey(sig.P256, rand.Reader))
	pub := k.Public()
	o := op.Op{ChainID: testChain, Author: n.id("A"), HasEra: true, Era: n.eras["a"], Counter: n.counters["A"] + 1,
		NotAfter: n.now + day, Kind: op.KindEnroll}
	o.Body.Enroll = op.Enroll{Node: op.PubKey{Alg: sig.P256, Bytes: pub.AppendBytes(nil)}, WireGuard: [32]byte{251},
		Owner: op.Owner{Area: path("t1")}, Name: []byte("bench"), Tags: must(op.NewPaths(path("t1")))}
	msg := op.AppendSigned(nil, &o)
	node := must(k.Sign(rand.Reader, msg))
	enc := op.AppendEnvelope(nil, &o, nil, []*sig.Signature{n.signature("A", msg), &node})
	e := new(op.Envelope)
	lim := n.s.Control().Params.Limits
	if err := e.Decode(enc, &lim); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		m := n.s.Mark()
		if err := n.f.Apply(e, n.now); err != nil {
			b.Fatal(err)
		}
		n.s.Rollback(m)
	}
}

func pool5000(b *testing.B) (*Chain, [][]byte, *net) {
	n := newNet(b)
	admins := []string{"A", "B", "C", "D", "E"}
	for _, a := range admins {
		n.admin(a, "e"+a, "t1", 2000, 30)
	}
	c := NewChain(n.s, must(NewSigCache(Ed25519P256{}, 16)), n.now)
	n.hold = true
	for k, a := range admins {
		for i := range 1000 {
			name := fmt.Sprintf("n%s%d", strings.ToLower(a), i)
			n.okErr(n.send(call{author: a, era: "e" + a, kind: op.KindEnroll, sign: []string{name}, body: func(b *op.Body) {
				b.Enroll = op.Enroll{Node: n.pub(name), WireGuard: [32]byte{byte(i), byte(i >> 8), byte(k), 7}, Owner: op.Owner{Area: path("t1")},
					Name: []byte(name), Tags: must(op.NewPaths())}
			}}))
		}
	}
	txs := n.take()
	recheck(b, c, txs)
	return c, txs, n
}

func recheck(b *testing.B, c *Chain, txs [][]byte) {
	c.ResetPool()
	for i, tx := range txs {
		if err := c.Check(tx); err != nil {
			b.Fatalf("check %d: %v", i, err)
		}
	}
}

func BenchmarkBlockCarriesPool5000(b *testing.B) {
	c, txs, n := pool5000(b)
	cycle := func() time.Duration {
		n.now++
		start := time.Now()
		if _, err := c.Finalize(nil, n.now, nil); err != nil {
			b.Fatal(err)
		}
		if err := c.Check(txs[0]); err != ErrCounter {
			b.Fatal(err)
		}
		took := time.Since(start)
		if len(c.check.ends) != len(txs) {
			b.Fatalf("carried %d", len(c.check.ends))
		}
		recheck(b, c, txs)
		return took
	}
	cycle()
	var carry time.Duration
	b.ReportAllocs()
	for b.Loop() {
		carry += cycle()
	}
	b.ReportMetric(float64(carry.Nanoseconds())/float64(b.N), "carry-ns/op")
}

func BenchmarkBlockThenRecheckPool5000(b *testing.B) {
	c, txs, n := pool5000(b)
	cycle := func() time.Duration {
		n.now++
		start := time.Now()
		if _, err := c.Finalize(nil, n.now, nil); err != nil {
			b.Fatal(err)
		}
		c.ResetPool()
		took := time.Since(start)
		recheck(b, c, txs)
		return took
	}
	cycle()
	var block time.Duration
	b.ReportAllocs()
	for b.Loop() {
		block += cycle()
	}
	b.ReportMetric(float64(block.Nanoseconds())/float64(b.N), "block-ns/op")
}

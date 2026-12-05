package fold

import (
	"fmt"
	"testing"

	"github.com/crn4/writ/access"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/dns"
	"github.com/crn4/writ/nodes"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

const benchGroups = 8

func group(i int) op.Path { return path("t1", fmt.Sprintf("g%d", i%benchGroups)) }

func accessNetwork(b testing.TB, count int) (*net, []state.FID) {
	n := newNet(b)
	n.admin("A", "a", "t1", 1_000_000, 100_000)
	n.f.verify = acceptAll{}
	fids := make([]state.FID, count)
	for i := range count {
		if i > 0 && i%900 == 0 {
			n.tick(1)
		}
		name := fmt.Sprintf("n%d", i)
		n.wg++
		n.okErr(n.send(call{author: "A", era: "a", kind: op.KindEnroll, sign: []string{name}, body: func(o *op.Body) {
			o.Enroll = op.Enroll{Node: n.pub(name), WireGuard: [32]byte{byte(i), byte(i >> 8), 1}, Owner: op.Owner{Area: path("t1")},
				Name: []byte(name), Tags: must(op.NewPaths(group(i)))}
		}}))
		a, cnt := n.lastRef("A")
		n.facts[name] = op.FactRef{Author: a, Counter: cnt}
		fids[i] = n.fid(name)
	}
	ports := must(op.NewPortRanges(op.PortRange{Proto: op.ProtoTCP, Low: 22, High: 22}, op.PortRange{Proto: op.ProtoTCP, Low: 443, High: 443}))
	for g := range benchGroups {
		n.okErr(n.send(call{author: "A", era: "a", kind: op.KindAssert, body: func(o *op.Body) {
			o.Assert = op.Assert{Fact: op.Fact{Kind: op.FactAllow, Source: op.Tag{Path: group(g)}, Destination: op.Tag{Path: group(g + 1)},
				Ports: ports, Prefixes: must(op.NewPrefixes())}}
		}}))
	}
	n.okErr(n.assertRoute("A", "a", "n1", prefix4(10, 0, 0, 0, 8)))
	n.okErr(n.send(call{author: "A", era: "a", kind: op.KindAssert, body: func(o *op.Body) {
		o.Assert = op.Assert{Fact: op.Fact{Kind: op.FactAllow, Source: op.Tag{Path: group(0)}, Destination: op.Tag{Path: group(1)},
			Ports: ports, Prefixes: must(op.NewPrefixes(prefix4(10, 1, 0, 0, 16)))}}
	}}))
	n.s.Commit()
	return n, fids
}

func BenchmarkAccessBuild256(b *testing.B) {
	n, _ := accessNetwork(b, 256)
	builder := access.NewBuilder()
	builder.Build(n.s, n.now)
	b.ReportAllocs()
	for b.Loop() {
		builder.Build(n.s, n.now)
	}
}

func BenchmarkAccessPermitted(b *testing.B) {
	n, fids := accessNetwork(b, 256)
	tb := access.NewBuilder().Build(n.s, n.now)
	src, dst := fids[benchGroups*20], fids[benchGroups*20+1]
	if !tb.Permitted(src, dst, op.ProtoTCP, 443) {
		b.Fatal("the flow is not permitted")
	}
	b.ReportAllocs()
	for b.Loop() {
		tb.Permitted(src, dst, op.ProtoTCP, 443)
	}
}

func BenchmarkAccessPermittedVia(b *testing.B) {
	n, fids := accessNetwork(b, 256)
	tb := access.NewBuilder().Build(n.s, n.now)
	src, gw, addr := fids[benchGroups*20], fids[1], [16]byte{10, 1, 7, 7}
	if !tb.PermittedVia(src, gw, &addr, 4, op.ProtoTCP, 443) {
		b.Fatal("the flow is not permitted")
	}
	b.ReportAllocs()
	for b.Loop() {
		tb.PermittedVia(src, gw, &addr, 4, op.ProtoTCP, 443)
	}
}

func BenchmarkFinalizeEmpty256(b *testing.B) {
	n, _ := accessNetwork(b, 256)
	c := NewChain(n.s, acceptAll{}, n.now)
	b.ReportAllocs()
	for b.Loop() {
		n.now++
		if _, err := c.Finalize(nil, n.now, nil); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkNodesBuild256(b *testing.B) {
	n, _ := accessNetwork(b, 256)
	tb := access.NewBuilder().Build(n.s, n.now)
	if nodes.Build(n.s, tb, nil).Len() != 256 {
		b.Fatal("the directory misses nodes")
	}
	b.ReportAllocs()
	for b.Loop() {
		nodes.Build(n.s, tb, nil)
	}
}

func BenchmarkNodesRebuild256(b *testing.B) {
	n, _ := accessNetwork(b, 256)
	tb := access.NewBuilder().Build(n.s, n.now)
	old := nodes.Build(n.s, tb, nil)
	b.ReportAllocs()
	for b.Loop() {
		nodes.Build(n.s, tb, old)
	}
}

func BenchmarkDNSBuild256(b *testing.B) {
	n, fids := accessNetwork(b, 256)
	c := &dataplane.Config{Self: fids[0], IPv6: [16]byte{0: 0xfd, 15: 1}}
	for i, f := range fids[1:] {
		c.Peers = append(c.Peers, dataplane.Peer{Node: f, IPv6: [16]byte{0: 0xfd, 14: byte((i + 2) >> 8), 15: byte(i + 2)}})
	}
	if dns.Build(n.s, c, 5).Len() != 256 {
		b.Fatal("the table misses names")
	}
	b.ReportAllocs()
	for b.Loop() {
		dns.Build(n.s, c, 5)
	}
}

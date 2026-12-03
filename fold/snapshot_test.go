package fold

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/crn4/writ/access"
	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/snapshot"
	"github.com/crn4/writ/state"
)

func tableFlowsAt(s *state.State, t uint64) map[flowKey]bool {
	return tableFlows(access.NewBuilder().Build(s, t), s)
}

func takeSnapshot(t testing.TB, s *state.State, log uint8) (snapshot.Meta, [][]byte) {
	t.Helper()
	var tk snapshot.Taker
	m := tk.Meta(s, log)
	decoded, err := snapshot.DecodeMeta(m.Append(nil))
	if err != nil {
		t.Fatalf("metadata: %v", err)
	}
	chunks := make([][]byte, decoded.Chunks())
	for i := range chunks {
		chunks[i] = snapshot.AppendChunk(nil, s, &decoded, i)
	}
	return decoded, chunks
}

func restore(t testing.TB, s *state.State, log uint8) *state.State {
	t.Helper()
	m, chunks := takeSnapshot(t, s, log)
	r, err := snapshot.NewRestorer(m, s.Commit())
	if err != nil {
		t.Fatalf("metadata: %v", err)
	}
	for i, c := range chunks {
		if err := r.Apply(i, c); err != nil {
			t.Fatalf("chunk %d: %v", i, err)
		}
	}
	out, err := r.Finish()
	if err != nil {
		t.Fatalf("restore: %v", err)
	}
	return out
}

func TestSnapshotRestoresTheState(t *testing.T) {
	for seed := range uint64(48) {
		d := newDiff(t, seed)
		d.gateways = seed%2 == 0
		d.prelude(int(seed))
		for range 40 {
			d.step()
		}
		s := d.n.s
		want := s.Commit()
		for log := range uint8(4) {
			r := restore(t, s, log)
			if r.AppHash() != want {
				t.Fatalf("seed %d, chunks of %d: the restored AppHash differs", seed, 1<<log)
			}
			if err := r.CheckDerived(d.n.now); err != nil {
				t.Fatalf("seed %d: restored derived state: %v", seed, err)
			}
			if _, ok := sameFlows(tableFlowsAt(s, d.n.now), tableFlowsAt(r, d.n.now)); !ok {
				t.Fatalf("seed %d: the restored access table differs", seed)
			}
		}
	}
}

func snapshotDiff(t testing.TB) *diff {
	d := newDiff(t, 7)
	d.prelude(7)
	for range 40 {
		d.step()
	}
	return d
}

func snapshotNet(t testing.TB) *net {
	return snapshotDiff(t).n
}

func exercise(t *testing.T, s *state.State, tail []sentOp) {
	now := tail[0].now
	if err := s.CheckDerived(now); err != nil {
		t.Fatalf("a freshly loaded state differs from its rebuild: %v", err)
	}
	access.NewBuilder().Build(s, now)
	f := New(s, acceptAll{})
	lim := s.Control().Params.Limits
	for _, o := range tail {
		var e op.Envelope
		if e.Decode(o.enc, &lim) == nil {
			_ = f.Apply(&e, o.now)
		}
		now = o.now
	}
	s.Commit()
	if err := s.CheckDerived(now); err != nil {
		t.Fatalf("after the tail: %v", err)
	}
	access.NewBuilder().Build(s, now)
}

func TestGenesisSnapshot(t *testing.T) {
	n := newNet(t)
	for log := range uint8(3) {
		if r := restore(t, n.s, log); r.AppHash() != n.s.Commit() || r.KeyCount() != n.s.KeyCount() || r.FactCount() != 0 {
			t.Fatalf("chunks of %d: the genesis state did not come back", 1<<log)
		}
	}
}

func FuzzMeta(f *testing.F) {
	n := snapshotNet(f)
	app := n.s.Commit()
	m, chunks := takeSnapshot(f, n.s, 2)
	f.Add(m.Append(nil), chunks[0], chunks[1])
	f.Fuzz(func(t *testing.T, meta, first, second []byte) {
		m, err := snapshot.DecodeMeta(meta)
		if err != nil {
			return
		}
		chosen, err := m.AppHash()
		if err != nil {
			return
		}
		for _, h := range [][32]byte{app, chosen} {
			r, err := snapshot.NewRestorer(m, h)
			if err != nil {
				continue
			}
			for i, c := range [][]byte{first, second} {
				if r.Apply(i, c) != nil {
					break
				}
			}
			r.Finish()
		}
	})
}

func TestTamperedChunkIsRejected(t *testing.T) {
	n := snapshotNet(t)
	m, chunks := takeSnapshot(t, n.s, 2)
	r, err := snapshot.NewRestorer(m, n.s.Commit())
	if err != nil {
		t.Fatal(err)
	}
	for i, c := range chunks {
		for _, at := range []int{0, len(c) / 2, len(c) - 1} {
			bad := append([]byte(nil), c...)
			bad[at] ^= 0x01
			if err := r.Apply(i, bad); err == nil {
				t.Fatalf("chunk %d with byte %d flipped was accepted", i, at)
			}
		}
		if err := r.Apply(i, c[:len(c)-1]); err == nil {
			t.Fatalf("truncated chunk %d was accepted", i)
		}
		if i+1 < len(chunks) {
			if err := r.Apply(i, chunks[i+1]); err == nil {
				t.Fatalf("chunk %d was accepted in place of %d", i+1, i)
			}
			if err := r.Apply(i+1, chunks[i+1]); !errors.Is(err, snapshot.ErrOrder) {
				t.Fatalf("chunk %d accepted before %d: %v", i+1, i, err)
			}
		}
		if err := r.Apply(i, c); err != nil {
			t.Fatalf("chunk %d after rejected attempts: %v", i, err)
		}
	}
	s, err := r.Finish()
	if err != nil || s.AppHash() != n.s.Commit() {
		t.Fatalf("restore after rejected chunks: %v", err)
	}
}

func TestTamperedMetaIsRejected(t *testing.T) {
	n := snapshotNet(t)
	m, _ := takeSnapshot(t, n.s, 2)
	app := n.s.Commit()
	for _, c := range []struct {
		name string
		edit func(m *snapshot.Meta)
	}{
		{"a chunk root", func(m *snapshot.Meta) { m.Roots[len(m.Roots)/2][0] ^= 1 }},
		{"a section count", func(m *snapshot.Meta) { m.Counts[state.SectionFacts]-- }},
		{"chunk size", func(m *snapshot.Meta) { m.ChunkLog = 3 }},
		{"two control records", func(m *snapshot.Meta) { m.Counts[state.SectionControl] = 2 }},
		{"two roots swapped", func(m *snapshot.Meta) { m.Roots[1], m.Roots[2] = m.Roots[2], m.Roots[1] }},
	} {
		bad := snapshot.Meta{ChunkLog: m.ChunkLog, Counts: m.Counts, Roots: append(m.Roots[:0:0], m.Roots...)}
		c.edit(&bad)
		if _, err := snapshot.NewRestorer(bad, app); err == nil {
			t.Errorf("metadata with %s changed was accepted", c.name)
		}
	}
	var other [32]byte
	if _, err := snapshot.NewRestorer(m, other); !errors.Is(err, snapshot.ErrMeta) {
		t.Fatal("metadata accepted against another AppHash")
	}
}

func FuzzLoader(f *testing.F) {
	d := snapshotDiff(f)
	m, chunks := takeSnapshot(f, d.n.s, snapshot.MaxChunkLog)
	d.n.record = true
	for range 20 {
		d.step()
	}
	tail := d.n.sent
	if len(tail) < 10 {
		f.Fatalf("only %d operations in the tail", len(tail))
	}
	for i := range chunks {
		sec, _, _ := m.Chunk(i)
		f.Add(byte(sec), chunks[i])
	}
	f.Fuzz(func(t *testing.T, sec byte, data []byte) {
		l := state.NewLoader()
		for i, c := range chunks {
			at, _, _ := m.Chunk(i)
			if at == state.Section(sec%byte(state.Sections)) {
				c = data
			}
			d := codec.NewDecoder(c)
			k, err := d.Array()
			if err != nil {
				continue
			}
			for range k {
				if l.Add(at, &d) != nil {
					break
				}
			}
		}
		if s, err := l.Finish(); err == nil {
			exercise(t, s, tail)
		}
	})
}

func TestRouteDNSInAppHash(t *testing.T) {
	hash := func(dns ...op.Address) [32]byte {
		n := newNet(t)
		n.admin("A", "a", "t1", 10, 60)
		n.okErr(n.enroll("A", "a", "gw", "t1", "t1"))
		n.okErr(n.assertRouteDNS("A", "a", "gw", []op.Prefix{prefix4(10, 0, 0, 0, 8)}, dns...))
		return n.s.Commit()
	}
	none, one, other := hash(), hash(addr4(10, 0, 0, 53)), hash(addr4(10, 0, 0, 54))
	if none == one || one == other {
		t.Fatal("the AppHash does not cover a Route's DNS servers")
	}
}

func TestSnapshotKeepsRouteDNS(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 10, 60)
	n.okErr(n.enroll("A", "a", "gw", "t1", "t1"))
	n.okErr(n.assertRouteDNS("A", "a", "gw", []op.Prefix{prefix4(10, 0, 0, 0, 8)}))
	n.okErr(n.assertRouteDNS("A", "a", "gw", []op.Prefix{prefix4(10, 0, 0, 0, 8), prefix6(16, 0xfd, 0x10)}, addr4(10, 15, 12, 100), addr6([16]byte{0xfd, 0x10, 15: 0x53})))
	s := n.s
	want := s.Commit()
	r := restore(t, s, 0)
	if r.AppHash() != want {
		t.Fatal("the restored AppHash differs")
	}
	var got []string
	for i := range r.FactCount() {
		f := state.FID(i)
		if r.Fact(f).Kind != state.FactRoute {
			continue
		}
		if !bytes.Equal(r.RouteDNS(f).Bytes(), s.RouteDNS(f).Bytes()) {
			t.Fatalf("route %d: DNS %x, want %x", f, r.RouteDNS(f).Bytes(), s.RouteDNS(f).Bytes())
		}
		got = append(got, fmt.Sprint(r.RouteDNS(f).Len()))
	}
	if strings.Join(got, ",") != "0,2" {
		t.Fatalf("DNS server counts %v", got)
	}
}

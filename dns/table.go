package dns

import (
	"bytes"
	"iter"
	"slices"

	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/state"
)

const (
	maxName  = 255
	sep      = 0
	userRoot = "user"
	topLevel = "internal"
)

type entry struct {
	off, n  uint32
	v6      [16]byte
	v4      [4]byte
	hasIPv4 bool
}

type Table struct {
	network []byte
	ttl     uint32
	zone    int
	start   int
	wire    int
	arena   []byte
	entries []entry
}

func Zone(network []byte) []byte {
	z := make([]byte, 0, len(network)+len(topLevel)+3)
	z = append(z, byte(len(network)))
	z = append(z, network...)
	z = append(z, byte(len(topLevel)))
	z = append(z, topLevel...)
	return append(z, 0)
}

func Build(s *state.State, c *dataplane.Config, ttl uint32) *Table {
	p := s.Params()
	t := newTable(p.NetworkName.Bytes(), ttl)
	if s.Fact(c.Self).Kind == state.FactNode {
		t.node(s, c.Self, c.IPv6, c.HasIPv4, c.IPv4)
	}
	for i := range c.Peers {
		pr := &c.Peers[i]
		t.node(s, pr.Node, pr.IPv6, pr.HasIPv4, pr.IPv4)
	}
	t.seal()
	return t
}

func Name(s *state.State, f state.FID) (string, bool) {
	if int(f) >= s.FactCount() || s.Fact(f).Kind != state.FactNode {
		return "", false
	}
	p := s.Params()
	network := p.NetworkName.Bytes()
	t := newTable(network, 0)
	t.node(s, f, [16]byte{}, false, [4]byte{})
	if len(t.entries) != 1 {
		return "", false
	}
	return t.fqdn(&t.entries[0]), true
}

func (t *Table) Names() iter.Seq2[string, [16]byte] {
	return func(yield func(string, [16]byte) bool) {
		if t == nil {
			return
		}
		for i := range t.entries {
			if !yield(t.fqdn(&t.entries[i]), t.entries[i].v6) {
				return
			}
		}
	}
}

func (t *Table) fqdn(e *entry) string {
	labels := bytes.Split(t.key(e), []byte{sep})
	slices.Reverse(labels)
	labels = append(labels, t.network, []byte(topLevel))
	return string(bytes.Join(labels, []byte(".")))
}

func newTable(network []byte, ttl uint32) *Table {
	return &Table{network: network, ttl: ttl, zone: len(network) + len(topLevel) + 3}
}

func (t *Table) seal() {
	slices.SortFunc(t.entries, func(a, b entry) int { return bytes.Compare(t.key(&a), t.key(&b)) })
	t.dropDuplicates()
}

func (t *Table) key(e *entry) []byte { return t.arena[e.off : e.off+e.n] }

func (t *Table) dropDuplicates() {
	keep := t.entries[:0]
	for i := 0; i < len(t.entries); {
		j := i + 1
		for j < len(t.entries) && bytes.Equal(t.key(&t.entries[i]), t.key(&t.entries[j])) {
			j++
		}
		if j == i+1 {
			keep = append(keep, t.entries[i])
		}
		i = j
	}
	t.entries = keep
}

func (t *Table) node(s *state.State, f state.FID, v6 [16]byte, hasIPv4 bool, v4 [4]byte) {
	n := s.Node(f)
	area := s.NodeArea(f)
	if h, ok := s.NameHolder(n.Personal, n.Subject, area, s.Bytes(n.Name), 0); !ok || h != f {
		return
	}
	t.begin()
	if n.Personal {
		label := s.Bytes(s.Key(n.Subject).Label)
		if len(label) == 0 {
			t.cancel()
			return
		}
		t.label([]byte(userRoot))
		t.label(label)
	} else {
		for c := area.Labels(); ; {
			l, ok := c.Next()
			if !ok {
				break
			}
			t.label(l)
		}
	}
	t.label(s.Bytes(n.Name))
	t.end(v6, hasIPv4, v4)
}

func (t *Table) begin() {
	t.start, t.wire = len(t.arena), t.zone
}

func (t *Table) cancel() { t.arena = t.arena[:t.start] }

func (t *Table) label(l []byte) {
	if len(t.arena) > t.start {
		t.arena = append(t.arena, sep)
	}
	t.arena = append(t.arena, l...)
	t.wire += 1 + len(l)
}

func (t *Table) end(v6 [16]byte, hasIPv4 bool, v4 [4]byte) {
	if t.wire > maxName {
		t.cancel()
		return
	}
	t.entries = append(t.entries, entry{off: uint32(t.start), n: uint32(len(t.arena) - t.start), v6: v6, v4: v4, hasIPv4: hasIPv4})
}

func (t *Table) Len() int { return len(t.entries) }

type found uint8

const (
	none found = iota
	exact
	branch
)

func (t *Table) find(k []byte) (found, *entry) {
	if len(k) == 0 {
		return branch, nil
	}
	lo, hi := 0, len(t.entries)
	for lo < hi {
		m := int(uint(lo+hi) >> 1)
		if bytes.Compare(t.key(&t.entries[m]), k) < 0 {
			lo = m + 1
		} else {
			hi = m
		}
	}
	if lo == len(t.entries) {
		return none, nil
	}
	e := &t.entries[lo]
	got := t.key(e)
	if bytes.Equal(got, k) {
		return exact, e
	}
	if len(got) > len(k) && got[len(k)] == sep && bytes.Equal(got[:len(k)], k) {
		return branch, nil
	}
	return none, nil
}

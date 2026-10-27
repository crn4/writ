package prefix

import "github.com/crn4/writ/op"

const none = -1

type node struct {
	child [2]int32
	value int32
}

type Trie struct {
	nodes []node
}

func New() *Trie {
	return &Trie{nodes: []node{{child: [2]int32{none, none}, value: none}, {child: [2]int32{none, none}, value: none}}}
}

func root(size uint8) int32 {
	if size == 4 {
		return 1
	}
	return 0
}

func bit(b []byte, i int) int { return int(b[i>>3]>>(7-i&7)) & 1 }

func Valid(p op.Prefix) bool {
	return (p.Size == 4 || p.Size == 16) && p.Bits <= 8*p.Size
}

func (t *Trie) Insert(p op.Prefix, value int32) bool {
	if !Valid(p) {
		return false
	}
	n := root(p.Size)
	for i := range int(p.Bits) {
		b := bit(p.Addr[:p.Size], i)
		next := t.nodes[n].child[b]
		if next == none {
			next = int32(len(t.nodes))
			t.nodes = append(t.nodes, node{child: [2]int32{none, none}, value: none})
			t.nodes[n].child[b] = next
		}
		n = next
	}
	t.nodes[n].value = value
	return true
}

func mapped(a *[16]byte) bool {
	return a[0]|a[1]|a[2]|a[3]|a[4]|a[5]|a[6]|a[7]|a[8]|a[9] == 0 && a[10] == 0xff && a[11] == 0xff
}

func (t *Trie) Lookup(a *[16]byte) (int32, bool) {
	key, bits, n := a[:], 128, int32(0)
	if mapped(a) {
		key, bits, n = a[12:], 32, 1
	}
	best := t.nodes[n].value
	for i := 0; i < bits; i++ {
		n = t.nodes[n].child[bit(key, i)]
		if n == none {
			break
		}
		if v := t.nodes[n].value; v != none {
			best = v
		}
	}
	return best, best != none
}

func (t *Trie) Len() int { return len(t.nodes) }

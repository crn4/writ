package qr

import "errors"

const (
	MinVersion = 1
	MaxVersion = 15
)

var ErrLong = errors.New("qr: the data does not fit a version 15 code at level M")

type group struct {
	ec, blocks1, data1, blocks2, data2 int
}

var levelM = [MaxVersion + 1]group{
	1: {10, 1, 16, 0, 0}, 2: {16, 1, 28, 0, 0}, 3: {26, 1, 44, 0, 0}, 4: {18, 2, 32, 0, 0}, 5: {24, 2, 43, 0, 0},
	6: {16, 4, 27, 0, 0}, 7: {18, 4, 31, 0, 0}, 8: {22, 2, 38, 2, 39}, 9: {22, 3, 36, 2, 37}, 10: {26, 4, 43, 1, 44},
	11: {30, 1, 50, 4, 51}, 12: {22, 6, 36, 2, 37}, 13: {22, 8, 37, 1, 38}, 14: {24, 4, 40, 5, 41}, 15: {24, 5, 41, 5, 42},
}

var alignment = [MaxVersion + 1][]int{
	2: {6, 18}, 3: {6, 22}, 4: {6, 26}, 5: {6, 30}, 6: {6, 34}, 7: {6, 22, 38}, 8: {6, 24, 42}, 9: {6, 26, 46},
	10: {6, 28, 50}, 11: {6, 30, 54}, 12: {6, 32, 58}, 13: {6, 34, 62}, 14: {6, 26, 46, 66}, 15: {6, 26, 48, 70},
}

func (g *group) dataBytes() int { return g.blocks1*g.data1 + g.blocks2*g.data2 }

func countBits(version int) int {
	if version < 10 {
		return 8
	}
	return 16
}

type Code struct {
	Version int
	Size    int
	dark    []bool
	fixed   []bool
}

func (c *Code) Dark(x, y int) bool {
	if x < 0 || y < 0 || x >= c.Size || y >= c.Size {
		return false
	}
	return c.dark[y*c.Size+x]
}

func Encode(data []byte) (*Code, error) {
	for v := MinVersion; v <= MaxVersion; v++ {
		g := &levelM[v]
		if 4+countBits(v)+8*len(data) <= 8*g.dataBytes() {
			return build(v, codewords(v, data)), nil
		}
	}
	return nil, ErrLong
}

type bits struct {
	b []byte
	n int
}

func (w *bits) put(v uint, n int) {
	for i := n - 1; i >= 0; i-- {
		if w.n%8 == 0 {
			w.b = append(w.b, 0)
		}
		if v>>uint(i)&1 == 1 {
			w.b[w.n/8] |= 0x80 >> uint(w.n%8)
		}
		w.n++
	}
}

func codewords(version int, data []byte) []byte {
	g := &levelM[version]
	capacity := 8 * g.dataBytes()
	var w bits
	w.put(0b0100, 4)
	w.put(uint(len(data)), countBits(version))
	for _, b := range data {
		w.put(uint(b), 8)
	}
	w.put(0, min(4, capacity-w.n))
	w.put(0, (8-w.n%8)%8)
	for pad := uint(0xEC); w.n < capacity; pad ^= 0xEC ^ 0x11 {
		w.put(pad, 8)
	}
	var blocks, ecs [][]byte
	gen := generator(g.ec)
	at := 0
	for i := range g.blocks1 + g.blocks2 {
		n := g.data1
		if i >= g.blocks1 {
			n = g.data2
		}
		blocks = append(blocks, w.b[at:at+n])
		ecs = append(ecs, remainder(w.b[at:at+n], gen))
		at += n
	}
	out := make([]byte, 0, g.dataBytes()+g.ec*len(blocks))
	for i := range max(g.data1, g.data2) {
		for _, b := range blocks {
			if i < len(b) {
				out = append(out, b[i])
			}
		}
	}
	for i := range g.ec {
		for _, e := range ecs {
			out = append(out, e[i])
		}
	}
	return out
}

func build(version int, words []byte) *Code {
	size := 17 + 4*version
	best := (*Code)(nil)
	bestScore := 0
	base := &Code{Version: version, Size: size, dark: make([]bool, size*size), fixed: make([]bool, size*size)}
	base.functions()
	base.place(words)
	for mask := range 8 {
		c := &Code{Version: version, Size: size, dark: append([]bool(nil), base.dark...), fixed: base.fixed}
		c.apply(mask)
		c.format(mask)
		if s := c.penalty(); best == nil || s < bestScore {
			best, bestScore = c, s
		}
	}
	return best
}

func (c *Code) set(x, y int, dark bool) {
	c.dark[y*c.Size+x] = dark
	c.fixed[y*c.Size+x] = true
}

func (c *Code) functions() {
	n := c.Size
	for i := range n {
		c.set(6, i, i%2 == 0)
		c.set(i, 6, i%2 == 0)
	}
	c.finder(3, 3)
	c.finder(n-4, 3)
	c.finder(3, n-4)
	pos := alignment[c.Version]
	for i, x := range pos {
		for j, y := range pos {
			if i == 0 && j == 0 || i == 0 && j == len(pos)-1 || i == len(pos)-1 && j == 0 {
				continue
			}
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					c.set(x+dx, y+dy, max(abs(dx), abs(dy)) != 1)
				}
			}
		}
	}
	c.format(0)
	if c.Version >= 7 {
		rem := c.Version
		for range 12 {
			rem = rem<<1 ^ rem>>11*0x1F25
		}
		v := c.Version<<12 | rem
		for i := range 18 {
			bit := v>>uint(i)&1 == 1
			a, b := n-11+i%3, i/3
			c.set(a, b, bit)
			c.set(b, a, bit)
		}
	}
}

func abs(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

func (c *Code) finder(cx, cy int) {
	for dy := -4; dy <= 4; dy++ {
		for dx := -4; dx <= 4; dx++ {
			x, y := cx+dx, cy+dy
			if x < 0 || y < 0 || x >= c.Size || y >= c.Size {
				continue
			}
			d := max(abs(dx), abs(dy))
			c.set(x, y, d != 2 && d != 4)
		}
	}
}

func (c *Code) format(mask int) {
	data := mask
	rem := data
	for range 10 {
		rem = rem<<1 ^ rem>>9*0x537
	}
	v := (data<<10 | rem) ^ 0x5412
	bit := func(i int) bool { return v>>uint(i)&1 == 1 }
	n := c.Size
	for i := range 6 {
		c.set(8, i, bit(i))
	}
	c.set(8, 7, bit(6))
	c.set(8, 8, bit(7))
	c.set(7, 8, bit(8))
	for i := 9; i < 15; i++ {
		c.set(14-i, 8, bit(i))
	}
	for i := range 8 {
		c.set(n-1-i, 8, bit(i))
	}
	for i := 8; i < 15; i++ {
		c.set(8, n-15+i, bit(i))
	}
	c.set(8, n-8, true)
}

func (c *Code) place(words []byte) {
	n := c.Size
	i := 0
	for right := n - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		up := (right+1)&2 == 0
		for vert := range n {
			y := vert
			if up {
				y = n - 1 - vert
			}
			for j := range 2 {
				x := right - j
				if c.fixed[y*n+x] || i >= 8*len(words) {
					continue
				}
				c.dark[y*n+x] = words[i/8]>>uint(7-i%8)&1 == 1
				i++
			}
		}
	}
}

func masked(mask, x, y int) bool {
	switch mask {
	case 0:
		return (x+y)%2 == 0
	case 1:
		return y%2 == 0
	case 2:
		return x%3 == 0
	case 3:
		return (x+y)%3 == 0
	case 4:
		return (x/3+y/2)%2 == 0
	case 5:
		return x*y%2+x*y%3 == 0
	case 6:
		return (x*y%2+x*y%3)%2 == 0
	}
	return ((x+y)%2+x*y%3)%2 == 0
}

func (c *Code) apply(mask int) {
	n := c.Size
	for y := range n {
		for x := range n {
			if !c.fixed[y*n+x] && masked(mask, x, y) {
				c.dark[y*n+x] = !c.dark[y*n+x]
			}
		}
	}
}

func (c *Code) penalty() int {
	n := c.Size
	score, dark := 0, 0
	line := make([]bool, n)
	for _, rows := range [2]bool{true, false} {
		for a := range n {
			for b := range n {
				if rows {
					line[b] = c.dark[a*n+b]
				} else {
					line[b] = c.dark[b*n+a]
				}
			}
			score += runs(line) + finders(line)
		}
	}
	for y := range n {
		for x := range n {
			d := c.dark[y*n+x]
			if d {
				dark++
			}
			if x < n-1 && y < n-1 && d == c.dark[y*n+x+1] && d == c.dark[(y+1)*n+x] && d == c.dark[(y+1)*n+x+1] {
				score += 3
			}
		}
	}
	total := n * n
	return score + 10*((abs(dark*20-total*10)+total-1)/total-1)
}

func runs(line []bool) int {
	score, run := 0, 1
	for i := 1; i <= len(line); i++ {
		if i < len(line) && line[i] == line[i-1] {
			run++
			continue
		}
		if run >= 5 {
			score += run - 2
		}
		run = 1
	}
	return score
}

var finderLike = [2][11]bool{
	{true, false, true, true, true, false, true, false, false, false, false},
	{false, false, false, false, true, false, true, true, true, false, true},
}

func finders(line []bool) int {
	score := 0
	for i := 0; i+11 <= len(line); i++ {
		for _, p := range finderLike {
			if [11]bool(line[i:i+11]) == p {
				score += 40
			}
		}
	}
	return score
}

var exp, log = tables()

func tables() ([512]byte, [256]byte) {
	var e [512]byte
	var l [256]byte
	x := 1
	for i := range 255 {
		e[i] = byte(x)
		l[x] = byte(i)
		x <<= 1
		if x&0x100 != 0 {
			x ^= 0x11D
		}
	}
	for i := 255; i < 512; i++ {
		e[i] = e[i-255]
	}
	return e, l
}

func mul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return exp[int(log[a])+int(log[b])]
}

func generator(n int) []byte {
	g := []byte{1}
	for i := range n {
		next := make([]byte, len(g)+1)
		for j, c := range g {
			next[j] ^= c
			next[j+1] ^= mul(c, exp[i])
		}
		g = next
	}
	return g[1:]
}

func remainder(data, gen []byte) []byte {
	r := make([]byte, len(gen))
	for _, b := range data {
		f := b ^ r[0]
		copy(r, r[1:])
		r[len(r)-1] = 0
		for i, g := range gen {
			r[i] ^= mul(g, f)
		}
	}
	return r
}

func (c *Code) Text(quiet int) []string {
	var out []string
	for y := -quiet; y < c.Size+quiet; y += 2 {
		row := make([]rune, 0, c.Size+2*quiet)
		for x := -quiet; x < c.Size+quiet; x++ {
			top, bottom := c.Dark(x, y), c.Dark(x, y+1)
			switch {
			case top && bottom:
				row = append(row, '█')
			case top:
				row = append(row, '▀')
			case bottom:
				row = append(row, '▄')
			default:
				row = append(row, ' ')
			}
		}
		out = append(out, string(row))
	}
	return out
}

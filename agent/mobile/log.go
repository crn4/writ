package mobile

import (
	"bytes"
	"strconv"
	"strings"
	"sync"
)

const maxLine = 512

type entry struct {
	line, key, until string
	repeat           int
}

type ring struct {
	mu      sync.Mutex
	entries []entry
	next    int
	full    bool
}

func newRing(n int) *ring { return &ring{entries: make([]entry, n)} }

func untimed(line string) (string, string) {
	if rest, ok := strings.CutPrefix(line, "time="); ok {
		if at, msg, ok := strings.Cut(rest, " "); ok {
			return msg, at
		}
	}
	return line, ""
}

func (r *ring) Write(p []byte) (int, error) {
	b := bytes.TrimRight(p, "\n")
	if len(b) > maxLine {
		b = b[:maxLine]
	}
	line := string(b)
	key, at := untimed(line)
	r.mu.Lock()
	defer r.mu.Unlock()
	n := len(r.entries)
	filled := r.next
	if r.full {
		filled = n
	}
	for j := 1; j <= min(filled, n/2); j++ {
		if e := &r.entries[(r.next-j+n)%n]; e.key == key {
			e.repeat++
			e.until = at
			return len(p), nil
		}
	}
	r.entries[r.next] = entry{line: line, key: key, repeat: 1}
	r.next = (r.next + 1) % n
	r.full = r.full || r.next == 0
	return len(p), nil
}

func (e *entry) String() string {
	if e.repeat < 2 {
		return e.line
	}
	s := e.line + " repeated=" + strconv.Itoa(e.repeat)
	if e.until != "" {
		s += " until=" + e.until
	}
	return s
}

func (r *ring) snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	add := func(es []entry) {
		for i := range es {
			out = append(out, es[i].String())
		}
	}
	if r.full {
		add(r.entries[r.next:])
	}
	add(r.entries[:r.next])
	return out
}
